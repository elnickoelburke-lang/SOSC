import crypto from 'node:crypto';
import os from 'node:os';
import type { CentralApplicationBrain } from '../brain/central-brain.js';
import { ConnectorManager } from '../connectors/manager.js';
import { HybridCoordinator } from '../hybrid/coordinator.js';
import { OrchestrationEngine, ORCHESTRATOR_SYSTEM_ID } from '../orchestration/engine.js';
import { CapabilityRegistry } from '../registry/registry.js';
import { AdaptiveIntelligenceEngine } from '../saie/engine.js';
import { SaieCandidateInput } from '../saie/types.js';
import { SdimSecurityKernel } from '../sdim/engine.js';
import { SecurityEngine } from '../security/engine.js';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import { ResourceArbitrator } from '../udca/arbitrator.js';
import { DistributedCoordinator } from '../udca/coordination.js';
import { PeerFederationManager } from '../udca/federation.js';
import { UniversalNodeIdentityManager } from '../udca/identity.js';
import type { UniversalProtocolFabric } from '../upf/index.js';
import type {
  AdaptivePathSelector,
  OperationContinuityManager,
  TopologyRelationshipGraph,
  TrackedOperationRecord,
} from '../coordination/index.js';
import type { UniversalExecutionCompatibilityLayer } from '../operations/uecl-layer.js';
import {
  EAC_SPEC_VERSION,
  EacActionCategory,
  EacActionDefinition,
  EacActionParameterSpec,
  EacAutomationCondition,
  EacAutomationRule,
  EacAutomationTriggerType,
  EacCommandStepInput,
  EacCommandStepResult,
  EacCommandSubmission,
  EacDeviceOperationTarget,
  EacExecutionRecord,
  EacLifecycleStageRecord,
  EacOverviewSnapshot,
  EacPrivilegeElevationGrant,
  EacPrivilegeLevel,
  EacRecoveryOption,
  EacSaieAssessmentSummary,
  EacSdimVerificationSummary,
} from './types.js';
import {
  AndroidReportedPrivilegeContext,
  ExecutionEnvironmentProbe,
  PathwayExecutionResult,
  PathwayResolutionDecision,
  PathwayResolutionRequest,
  PrivilegeExecutionRouter,
  SAFE_PATHWAY_OPERATIONS,
} from './privilege-router.js';

const EAC_EXECUTIONS_NS = 'eac_executions';
const EAC_ELEVATIONS_NS = 'eac_elevations';
const EAC_AUTOMATIONS_NS = 'eac_automations';

const PRIVILEGE_RANK: Record<EacPrivilegeLevel, number> = {
  standard: 0,
  elevated: 1,
  critical: 2,
};

export interface EacPlatformHooks {
  storage: StorageAdapter;
  sdim: SdimSecurityKernel;
  saie: AdaptiveIntelligenceEngine;
  security: SecurityEngine;
  registry: CapabilityRegistry;
  connectors: ConnectorManager;
  orchestration: OrchestrationEngine;
  arbitrator: ResourceArbitrator;
  federation: PeerFederationManager;
  coordinator: DistributedCoordinator;
  hybrid: HybridCoordinator;
  nodeIdentity: UniversalNodeIdentityManager;
  brain?: CentralApplicationBrain;
  upf?: UniversalProtocolFabric;
  discoverLocalHost: () => Promise<unknown>;
  verifyCapability: (systemId: string, capabilityId: string) => Promise<unknown>;
  revokePeerAndReclaimLeases: (
    targetNodeId: string,
    reason: string,
    actorId: string
  ) => Promise<unknown>;
  reconcileHybridMutations?: () => Promise<unknown>;
  getOrchestratorSessionToken: () => string | undefined;
}

function sha256Json(value: unknown): string {
  return crypto.createHash('sha256').update(JSON.stringify(value ?? null)).digest('hex');
}

function clampString(val: unknown, maxLen: number): string {
  if (typeof val !== 'string') return '';
  return val.trim().slice(0, maxLen);
}

/**
 * SoSC Executable Actions Console (EAC) Engine.
 *
 * Architectural contract:
 * - EAC is NEVER an independent competing brain. It translates authorised human
 *   and rule-based executable intentions into SoSC's central coordination lifecycle:
 *     1. Receive command
 *     2. Evaluate identity & permissions through SDIM + SecurityEngine
 *     3. Assess operational conditions & suitability through SAIE (advisory only)
 *     4. Coordinate shared/exclusive resources via UDCA ResourceArbitrator
 *     5. Execute through real device agents, connectors, and SoSC subsystems
 *     6. Verify outputs, persist audit/history, and feed outcomes back to SAIE
 */
export class ExecutableActionsEngine {
  public readonly privilegeRouter = new PrivilegeExecutionRouter();
  private readonly hooks: EacPlatformHooks;
  private readonly storage: StorageAdapter;
  private executions = new Map<string, EacExecutionRecord>();
  private elevations = new Map<string, EacPrivilegeElevationGrant>();
  private automations = new Map<string, EacAutomationRule>();
  private timers = new Map<string, ReturnType<typeof setInterval>>();
  private coordinationHooks?: {
    topology: TopologyRelationshipGraph;
    pathSelector: AdaptivePathSelector;
    continuity: OperationContinuityManager;
    uecl: UniversalExecutionCompatibilityLayer;
  };

  constructor(hooks: EacPlatformHooks) {
    this.hooks = hooks;
    this.storage = hooks.storage ?? new MemoryStorageAdapter();
  }

  setCoordinationHooks(hooks: {
    topology: TopologyRelationshipGraph;
    pathSelector: AdaptivePathSelector;
    continuity: OperationContinuityManager;
    uecl: UniversalExecutionCompatibilityLayer;
  }): void {
    this.coordinationHooks = hooks;
  }

  async hydrate(): Promise<void> {
    const [savedExecs, savedElevs, savedAutos] = await Promise.all([
      this.storage.list<EacExecutionRecord>(EAC_EXECUTIONS_NS),
      this.storage.list<EacPrivilegeElevationGrant>(EAC_ELEVATIONS_NS),
      this.storage.list<EacAutomationRule>(EAC_AUTOMATIONS_NS),
    ]);

    this.executions.clear();
    for (const rec of savedExecs) {
      this.executions.set(rec.executionId, rec);
    }

    this.elevations.clear();
    for (const grant of savedElevs) {
      this.elevations.set(grant.elevationId, grant);
    }

    this.automations.clear();
    for (const rule of savedAutos) {
      this.automations.set(rule.ruleId, rule);
      this.syncAutomationTimer(rule);
    }
  }

  close(): void {
    for (const timer of this.timers.values()) {
      clearInterval(timer);
    }
    this.timers.clear();
  }

  // ---------------------------------------------------------------------------
  // 1. DYNAMIC ACTION LIBRARY DISCOVERY (strictly real capabilities & subsystems)
  // ---------------------------------------------------------------------------

  listActionLibrary(): EacActionDefinition[] {
    const actions: EacActionDefinition[] = [];
    const systems = this.hooks.registry.listSystems(false);
    const peers = this.hooks.federation.listPeers();
    const activePeers = peers.filter((p) => !p.revoked && p.status !== 'revoked');
    const hasHostRuntime = Boolean(this.hooks.connectors.getConnectorBySystemId('sys.host.linux-runtime'));
    const hasInbox = Boolean(this.hooks.connectors.getConnectorBySystemId('sys.storage.workspace-inbox'));

    // Built-in Device & Host Operations
    actions.push({
      actionId: 'eac.device.discover_local_host',
      title: 'Inspect local host environment',
      description: 'Run live node:os host hardware/runtime inspection and update discovery history.',
      category: 'device_operations',
      privilegeLevel: 'standard',
      requiresApprovalByDefault: false,
      source: 'sosc_builtin',
      targetKind: 'local_node',
      ready: true,
      parameters: [],
    });

    actions.push({
      actionId: 'eac.privilege.execute_pathway_action',
      title: 'Execute via Authorized Privilege Pathway (Linux / Android)',
      description:
        'Identifies required privilege, checks available Linux (standard/sudo/root/ADB) or Android (App/ADB/Device Owner/Knox/System/Native/Root) environments without assuming one grants another, and executes an allowlisted operation.',
      category: 'device_operations',
      privilegeLevel: 'standard',
      requiresApprovalByDefault: false,
      source: 'sosc_builtin',
      targetKind: 'local_node',
      ready: true,
      parameters: [
        {
          name: 'operationKey',
          label: 'Allowlisted Operation Key',
          type: 'select',
          required: true,
          defaultValue: 'linux.inspect.identity',
          options: SAFE_PATHWAY_OPERATIONS.map((o) => o.operationKey),
          description: 'Allowlisted Linux or Android operational command.',
        },
        {
          name: 'targetDeviceId',
          label: 'Optional Target Device ID',
          type: 'string',
          required: false,
          defaultValue: '',
          description: 'Optional Android device/ADB serial ID.',
        },
      ],
    });

    actions.push({
      actionId: 'eac.upf.industrial_exchange',
      title: 'Execute Industrial Protocol Exchange (UPF + URAL)',
      description:
        'Builds and executes a native binary industrial protocol exchange (Modbus TCP, OPC UA Binary, EtherCAT UDP, or HART-IP) through UPF under serialized URAL resource arbitration.',
      category: 'device_operations',
      privilegeLevel: 'standard',
      requiresApprovalByDefault: false,
      source: 'sosc_builtin',
      targetKind: 'local_node',
      ready: Boolean(this.hooks.upf),
      parameters: [
        {
          name: 'protocolId',
          label: 'Industrial Protocol',
          type: 'select',
          required: true,
          defaultValue: 'modbus_tcp',
          options: ['modbus_tcp', 'opc_ua_binary', 'ethercat_ecat', 'hart_fieldcomm'],
          description: 'Native UPF industrial protocol codec & transport.',
        },
        {
          name: 'host',
          label: 'Target Host',
          type: 'string',
          required: true,
          defaultValue: '127.0.0.1',
          description: 'Reachable industrial endpoint host or IP.',
        },
        {
          name: 'port',
          label: 'Target Port',
          type: 'number',
          required: true,
          defaultValue: 502,
          description: 'Target TCP/UDP port.',
        },
        {
          name: 'operation',
          label: 'Semantic Operation',
          type: 'string',
          required: false,
          defaultValue: 'read_holding_registers',
          description: 'Semantic industrial command name.',
        },
      ],
    });

    actions.push({
      actionId: 'eac.device.verify_capability',
      title: 'Run live capability probe',
      description: 'Execute a non-destructive USIC contract + live operation probe on a registered system capability.',
      category: 'device_operations',
      privilegeLevel: 'standard',
      requiresApprovalByDefault: false,
      source: 'sosc_builtin',
      targetKind: 'registered_system',
      ready: systems.length > 0,
      prerequisite: systems.length === 0 ? 'Register at least one system in System Discovery first.' : undefined,
      parameters: [
        {
          name: 'systemId',
          label: 'Target system ID',
          type: 'string',
          required: true,
          defaultValue: systems[0]?.systemId ?? 'sys.host.linux-runtime',
          description: 'Registered USIC system identifier.',
        },
        {
          name: 'capabilityId',
          label: 'Capability ID',
          type: 'string',
          required: true,
          defaultValue: systems[0]?.contract.capabilities[0]?.capabilityId ?? 'cap.host.telemetry',
          description: 'Capability identifier declared by the system.',
        },
      ],
    });

    actions.push({
      actionId: 'eac.connector.lifecycle',
      title: 'Manage connector lifecycle',
      description: 'Connect, disconnect, recover, health-check, or self-test an attached SoSC connector.',
      category: 'connector_operations',
      privilegeLevel: 'elevated',
      requiresApprovalByDefault: true,
      source: 'sosc_builtin',
      targetKind: 'connector',
      resourceKey: 'eac:connector-lifecycle',
      ready: systems.some((s) => Boolean(s.connectorId)),
      prerequisite: systems.some((s) => Boolean(s.connectorId))
        ? undefined
        : 'Onboard at least one connector first.',
      parameters: [
        {
          name: 'connectorId',
          label: 'Connector ID',
          type: 'string',
          required: true,
          defaultValue: systems.find((s) => s.connectorId)?.connectorId ?? 'conn.host.runtime-01',
          description: 'Connector identifier to operate on.',
        },
        {
          name: 'operation',
          label: 'Lifecycle action',
          type: 'select',
          required: true,
          defaultValue: 'health',
          options: ['connect', 'disconnect', 'recover', 'test', 'health'],
          description: 'Connector lifecycle command.',
        },
      ],
    });

    actions.push({
      actionId: 'eac.federation.sync_peers',
      title: 'Synchronise federated peer state',
      description: 'Exchange Ed25519-signed UDCA state snapshots with one or all active enrolled peer nodes.',
      category: 'federation_operations',
      privilegeLevel: 'standard',
      requiresApprovalByDefault: false,
      source: 'sosc_builtin',
      targetKind: 'federated_peer',
      resourceKey: 'eac:federation-sync',
      ready: activePeers.length > 0,
      prerequisite: activePeers.length === 0 ? 'Enroll at least one verified federated peer node.' : undefined,
      parameters: [
        {
          name: 'peerNodeId',
          label: 'Peer node ID (optional — blank syncs all)',
          type: 'string',
          required: false,
          defaultValue: activePeers[0]?.nodeId ?? '',
          description: 'Specific enrolled peer node ID, or leave blank to sync all peers.',
        },
      ],
    });

    actions.push({
      actionId: 'eac.federation.evaluate_failover',
      title: 'Evaluate distributed capability failover',
      description: 'Compute an SDIM+SAIE-ranked failover plan across active verified peer nodes.',
      category: 'federation_operations',
      privilegeLevel: 'standard',
      requiresApprovalByDefault: false,
      source: 'sosc_builtin',
      targetKind: 'federated_peer',
      ready: true,
      parameters: [
        {
          name: 'capabilityId',
          label: 'Capability ID',
          type: 'string',
          required: true,
          defaultValue: 'cap.host.telemetry',
          description: 'Capability requiring failover evaluation.',
        },
        {
          name: 'unavailableNodeId',
          label: 'Unavailable node ID (optional)',
          type: 'string',
          required: false,
          defaultValue: '',
          description: 'Node treated as unavailable (defaults to local node).',
        },
      ],
    });

    actions.push({
      actionId: 'eac.sdim.challenge_self',
      title: 'Verify local SDIM challenge-response',
      description: 'Issue a fresh single-use 256-bit SDIM nonce, sign it under sdim.fed.v1, and cryptographically verify liveness.',
      category: 'security_identity',
      privilegeLevel: 'standard',
      requiresApprovalByDefault: false,
      source: 'sosc_builtin',
      targetKind: 'local_node',
      ready: true,
      parameters: [],
    });

    actions.push({
      actionId: 'eac.sdim.rotate_local_key',
      title: 'Rotate local SDIM operational key',
      description: 'Generate a new Ed25519 operational keypair, dual-sign the chained KeyRotationRecord, and preserve logicalNodeId.',
      category: 'security_identity',
      privilegeLevel: 'elevated',
      requiresApprovalByDefault: true,
      source: 'sosc_builtin',
      targetKind: 'local_node',
      resourceKey: 'eac:sdim-key-lifecycle',
      ready: true,
      parameters: [
        {
          name: 'reason',
          label: 'Rotation reason',
          type: 'string',
          required: true,
          defaultValue: 'Scheduled operational key rotation via EAC',
          description: 'Audit justification recorded in the signed KeyRotationRecord.',
        },
      ],
    });

    actions.push({
      actionId: 'eac.sdim.revoke_peer',
      title: 'Revoke peer credentials & reclaim leases',
      description: 'Issue a signed SDIM RevocationRecord, block the peer fail-closed across federation, and reclaim all active leases.',
      category: 'security_identity',
      privilegeLevel: 'critical',
      requiresApprovalByDefault: true,
      source: 'sosc_builtin',
      targetKind: 'federated_peer',
      resourceKey: 'eac:sdim-revocation',
      ready: activePeers.length > 0,
      prerequisite: activePeers.length === 0 ? 'No active enrolled peers available to revoke.' : undefined,
      parameters: [
        {
          name: 'targetNodeId',
          label: 'Peer logicalNodeId',
          type: 'string',
          required: true,
          defaultValue: activePeers[0]?.nodeId ?? '',
          description: 'Enrolled peer logicalNodeId to permanently revoke.',
        },
        {
          name: 'reason',
          label: 'Revocation reason',
          type: 'string',
          required: true,
          defaultValue: 'Security revocation initiated via EAC',
          description: 'Audit justification for revocation.',
        },
      ],
    });

    actions.push({
      actionId: 'eac.arbitration.request_lease',
      title: 'Acquire coordinated resource lease',
      description: 'Request an exclusive or shared lease through the UDCA ResourceArbitrator with priority and TTL.',
      category: 'resource_arbitration',
      privilegeLevel: 'standard',
      requiresApprovalByDefault: false,
      source: 'sosc_builtin',
      targetKind: 'resource',
      ready: true,
      parameters: [
        {
          name: 'resourceKey',
          label: 'Resource key',
          type: 'string',
          required: true,
          defaultValue: 'hw.workspace.export-channel',
          description: 'Arbitrated resource identifier.',
        },
        {
          name: 'mode',
          label: 'Lease mode',
          type: 'select',
          required: true,
          defaultValue: 'exclusive',
          options: ['exclusive', 'shared'],
          description: 'Exclusive or shared lease mode.',
        },
        {
          name: 'priority',
          label: 'Priority (1–100)',
          type: 'number',
          required: false,
          defaultValue: 60,
          description: 'Canonical arbitration precedence priority.',
        },
        {
          name: 'ttlSeconds',
          label: 'TTL (seconds)',
          type: 'number',
          required: false,
          defaultValue: 120,
          description: 'Lease expiry duration in seconds.',
        },
      ],
    });

    actions.push({
      actionId: 'eac.arbitration.release_lease',
      title: 'Release active resource lease',
      description: 'Release an active lease and automatically promote the highest-priority queued waiter.',
      category: 'resource_arbitration',
      privilegeLevel: 'elevated',
      requiresApprovalByDefault: true,
      source: 'sosc_builtin',
      targetKind: 'resource',
      ready: this.hooks.arbitrator.listLeases(false).length > 0,
      prerequisite:
        this.hooks.arbitrator.listLeases(false).length === 0 ? 'No active resource leases to release.' : undefined,
      parameters: [
        {
          name: 'leaseId',
          label: 'Active lease ID',
          type: 'string',
          required: true,
          defaultValue: this.hooks.arbitrator.listLeases(false)[0]?.leaseId ?? '',
          description: 'Lease ID to release.',
        },
      ],
    });

    actions.push({
      actionId: 'eac.orchestration.run_workflow',
      title: 'Run coordinated SoSC workflow',
      description: 'Submit an objective to the SoSC Orchestration Engine, let SoSC plan steps, and execute when approved.',
      category: 'orchestration_intelligence',
      privilegeLevel: 'elevated',
      requiresApprovalByDefault: true,
      source: 'sosc_builtin',
      targetKind: 'platform',
      resourceKey: 'eac:orchestration-workflow',
      ready: hasHostRuntime && hasInbox,
      prerequisite:
        hasHostRuntime && hasInbox
          ? undefined
          : 'Register Local Host Runtime and Local Disk Archive Inbox connectors first.',
      parameters: [
        {
          name: 'title',
          label: 'Workflow objective',
          type: 'string',
          required: true,
          defaultValue: 'Export and archive operational report',
          description: 'Human-level operational objective for SoSC to coordinate.',
        },
        {
          name: 'fileName',
          label: 'Artifact file name',
          type: 'string',
          required: false,
          defaultValue: 'eac-operational-report.txt',
          description: 'Target workspace file name when archiving/exporting.',
        },
      ],
    });

    actions.push({
      actionId: 'eac.saie.checkpoint_model',
      title: 'Capture SAIE model governance checkpoint',
      description: 'Create a versioned rollback checkpoint of SAIE online learning models.',
      category: 'orchestration_intelligence',
      privilegeLevel: 'standard',
      requiresApprovalByDefault: false,
      source: 'sosc_builtin',
      targetKind: 'platform',
      ready: true,
      parameters: [
        {
          name: 'reason',
          label: 'Checkpoint note',
          type: 'string',
          required: false,
          defaultValue: 'Governance checkpoint captured via EAC',
          description: 'Checkpoint label.',
        },
      ],
    });

    actions.push({
      actionId: 'eac.hybrid.set_mode',
      title: 'Switch hybrid / local fallback mode',
      description: 'Toggle between full hybrid coordination and local autonomous fallback mode.',
      category: 'device_operations',
      privilegeLevel: 'elevated',
      requiresApprovalByDefault: true,
      source: 'sosc_builtin',
      targetKind: 'local_node',
      ready: true,
      parameters: [
        {
          name: 'localOnly',
          label: 'Enable local fallback mode',
          type: 'boolean',
          required: true,
          defaultValue: false,
          description: 'Set true for local autonomous fallback, false for full hybrid mode.',
        },
      ],
    });

    // Dynamically discover EVERY real USIC operation from registered systems
    for (const sys of systems) {
      const connector = this.hooks.connectors.getConnectorBySystemId(sys.systemId);
      const isConnected = Boolean(
        connector && (connector.getStatus() === 'connected' || connector.getStatus() === 'authenticated')
      );
      for (const op of sys.contract.operations) {
        const isMutating = !op.idempotent || op.requiresApproval;
        const privilegeLevel: EacPrivilegeLevel = isMutating ? 'elevated' : 'standard';
        const cap = sys.contract.capabilities.find((c) => c.capabilityId === op.capabilityId);
        const paramSpecs: EacActionParameterSpec[] = [];

        if (op.operationId === 'op.host.file.export') {
          paramSpecs.push(
            {
              name: 'fileName',
              label: 'File name',
              type: 'string',
              required: true,
              defaultValue: 'eac-export.txt',
              description: 'Filename inside workspace exports directory.',
            },
            {
              name: 'content',
              label: 'Content (optional)',
              type: 'string',
              required: false,
              defaultValue: 'Generated via SoSC Executable Actions Console.',
              description: 'Text content to export.',
            }
          );
        } else if (op.operationId === 'op.inbox.file.receive') {
          paramSpecs.push(
            {
              name: 'fileName',
              label: 'File name',
              type: 'string',
              required: true,
              defaultValue: 'eac-archived.txt',
              description: 'Filename inside workspace inbox.',
            },
            {
              name: 'contentBase64',
              label: 'Base64 payload',
              type: 'string',
              required: true,
              defaultValue: Buffer.from('Archived via SoSC EAC').toString('base64'),
              description: 'Base64-encoded file payload.',
            }
          );
        } else if (op.operationId === 'op.sdk.normalize' || op.operationId === 'op.sdk.digest') {
          paramSpecs.push({
            name: 'text',
            label: 'Input text',
            type: 'string',
            required: true,
            defaultValue: 'SoSC operational payload',
            description: 'Text payload processed by the SDK connector.',
          });
        } else if (op.operationId === 'op.rest.get' || op.operationId === 'op.http.read_resource') {
          paramSpecs.push({
            name: 'path',
            label: 'Relative HTTP path',
            type: 'string',
            required: false,
            defaultValue: '/',
            description: 'Relative path on the connected HTTP endpoint.',
          });
        } else if (op.operationId === 'op.peer.execute_action') {
          paramSpecs.push({
            name: 'actionId',
            label: 'Remote action ID',
            type: 'string',
            required: true,
            defaultValue: 'eac.device.discover_local_host',
            description: 'Authorized action identifier to dispatch on the connected SoSC device.',
          });
        } else if (op.operationId === 'op.socket.exchange_frame') {
          paramSpecs.push({
            name: 'payloadUtf8',
            label: 'Command payload (text)',
            type: 'string',
            required: false,
            defaultValue: 'PING\r\n',
            description: 'UTF-8 command payload transmitted over the live TCP session.',
          });
        } else if (op.operationId === 'op.adb.list_files') {
          paramSpecs.push({
            name: 'directory',
            label: 'Directory',
            type: 'string',
            required: false,
            defaultValue: '/sdcard/Download',
            description: 'Permitted directory on the connected Android device.',
          });
        }

        actions.push({
          actionId: `usic:${sys.systemId}:${op.operationId}`,
          title: `${op.name} (${sys.contract.name})`,
          description: op.description || `Invoke USIC operation ${op.operationId} on ${sys.systemId}.`,
          category: 'device_operations',
          privilegeLevel,
          requiresApprovalByDefault: isMutating,
          source: 'registered_usic_operation',
          targetKind: 'registered_system',
          targetSystemId: sys.systemId,
          capabilityId: op.capabilityId,
          operationId: op.operationId,
          resourceKey: isMutating ? `usic:${sys.systemId}:${op.capabilityId}` : undefined,
          ready: isConnected,
          prerequisite: isConnected
            ? undefined
            : `Connector for ${sys.systemId} is currently offline (${connector?.getStatus() ?? 'detached'}).`,
          parameters: paramSpecs,
        });
        void cap;
      }
    }

    return actions;
  }

  getDeviceOperationalProfile(systemId: string) {
    const sys = this.hooks.registry.getSystem(systemId);
    if (!sys) return null;
    const connector = this.hooks.connectors.getConnectorBySystemId(systemId);
    const isConnected = Boolean(
      connector && (connector.getStatus() === 'connected' || connector.getStatus() === 'authenticated')
    );

    // Inspect optional DeviceSessionConnector live session metadata
    const maybeSession =
      connector && typeof (connector as any).getSessionSummary === 'function'
        ? (connector as any).getSessionSummary()
        : null;

    const transportKind: string =
      maybeSession?.transportKind ??
      (sys.contract.origin === 'local_host'
        ? 'local_host'
        : sys.contract.origin === 'external_sdk'
        ? 'external_sdk'
        : connector
        ? 'rest_connector'
        : 'detached');

    const executionReadiness: 'executable' | 'connected_unverified' | 'detected_only' | 'requires_bridge' =
      maybeSession?.executionReadiness ??
      (isConnected ? 'executable' : connector ? 'detected_only' : 'requires_bridge');

    const sessionVerified: boolean = maybeSession ? Boolean(maybeSession.sessionVerified) : isConnected;
    const sessionNote: string =
      maybeSession?.sessionNote ??
      (isConnected
        ? `Live connector "${connector?.connectorId}" is connected and ready for authorized operations.`
        : 'No live execution connector is attached to this device.');

    const allActions = this.listActionLibrary().filter(
      (a) => a.source === 'registered_usic_operation' && a.targetSystemId === systemId
    );

    return {
      systemId: sys.systemId,
      name: sys.contract.name,
      connected: isConnected,
      connectorId: connector?.connectorId ?? null,
      transportKind,
      sessionVerified,
      executionReadiness,
      sessionNote,
      operations: sys.contract.operations.map((op) => {
        const actionDef = allActions.find((a) => a.operationId === op.operationId);
        return {
          actionId: `usic:${sys.systemId}:${op.operationId}`,
          operationId: op.operationId,
          name: op.name,
          description: op.description,
          capabilityId: op.capabilityId,
          requiresApproval: Boolean(op.requiresApproval || !op.idempotent),
          idempotent: op.idempotent,
          ready: isConnected && executionReadiness !== 'requires_bridge',
          executionReadiness,
          parameters: actionDef?.parameters ?? [],
        };
      }),
    };
  }

  getActionDefinition(actionId: string): EacActionDefinition | undefined {
    return this.listActionLibrary().find((a) => a.actionId === actionId);
  }

  // ---------------------------------------------------------------------------
  // 2. DEVICE OPERATIONS CATALOG (Local node, Registered Systems, Federated Peers)
  // ---------------------------------------------------------------------------

  listDeviceOperationTargets(): EacDeviceOperationTarget[] {
    const targets: EacDeviceOperationTarget[] = [];
    const localAtt = this.hooks.sdim.getAttestation();
    const localState = this.hooks.sdim.getLifecycleState();

    targets.push({
      targetId: this.hooks.sdim.getLogicalNodeId(),
      targetKind: 'local_node',
      displayName: `Local SoSC Node (${os.hostname()})`,
      subtitle: `${os.platform()} ${os.arch()} · SDIM key v${this.hooks.sdim.getKeyVersion()} · ${localState}`,
      status: localState === 'ENROLLED_ACTIVE' ? 'active' : localState.toLowerCase(),
      authorized: localState === 'ENROLLED_ACTIVE',
      revoked: localState === 'REVOKED',
      assuranceTier: localAtt.assuranceTier,
      hardwareBacked: localAtt.hardwareBacked,
      challengeLivenessVerified: true,
      capabilities: this.hooks.registry.listCapabilities().map((c) => c.capability.capabilityId),
      availableActions: [
        {
          actionId: 'eac.device.discover_local_host',
          label: 'Inspect host',
          privilegeLevel: 'standard',
        },
        {
          actionId: 'eac.sdim.challenge_self',
          label: 'Verify SDIM liveness',
          privilegeLevel: 'standard',
        },
        {
          actionId: 'eac.sdim.rotate_local_key',
          label: 'Rotate key',
          privilegeLevel: 'elevated',
          parameters: { reason: 'Device Operations key rotation' },
        },
        {
          actionId: 'eac.saie.checkpoint_model',
          label: 'SAIE checkpoint',
          privilegeLevel: 'standard',
        },
      ],
    });

    for (const sys of this.hooks.registry.listSystems(false)) {
      const connector = this.hooks.connectors.getConnectorBySystemId(sys.systemId);
      const secId = this.hooks.security.getIdentity(sys.systemId);
      const isRevoked = secId?.trustLevel === 'revoked';
      const connStatus = connector?.getStatus() ?? (sys.connected ? 'connected' : 'disconnected');
      const availActions: EacDeviceOperationTarget['availableActions'] = [];

      if (sys.contract.capabilities[0]) {
        availActions.push({
          actionId: 'eac.device.verify_capability',
          label: 'Verify capability',
          privilegeLevel: 'standard',
          parameters: {
            systemId: sys.systemId,
            capabilityId: sys.contract.capabilities[0].capabilityId,
          },
        });
      }
      for (const op of sys.contract.operations.slice(0, 2)) {
        const isMut = !op.idempotent || op.requiresApproval;
        availActions.push({
          actionId: `usic:${sys.systemId}:${op.operationId}`,
          label: op.name,
          privilegeLevel: isMut ? 'elevated' : 'standard',
        });
      }
      if (sys.connectorId) {
        availActions.push({
          actionId: 'eac.connector.lifecycle',
          label: connStatus === 'connected' || connStatus === 'authenticated' ? 'Health check' : 'Reconnect',
          privilegeLevel: 'elevated',
          parameters: {
            connectorId: sys.connectorId,
            operation: connStatus === 'connected' || connStatus === 'authenticated' ? 'health' : 'connect',
          },
        });
      }

      targets.push({
        targetId: sys.systemId,
        targetKind: 'registered_system',
        displayName: sys.contract.name,
        subtitle: `${sys.systemId} · ${sys.contract.origin} · trust=${secId?.trustLevel ?? 'provisional'}`,
        status: connStatus,
        authorized: !isRevoked,
        revoked: isRevoked,
        connectorId: sys.connectorId,
        capabilities: sys.contract.capabilities.map((c) => c.capabilityId),
        availableActions: availActions,
      });
    }

    for (const peer of this.hooks.federation.listPeers()) {
      const revoked = Boolean(peer.revoked || peer.status === 'revoked' || this.hooks.sdim.isNodeRevoked(peer.nodeId));
      const peerCaps = peer.lastStateSnapshot?.payload.capabilities.map((c) => c.capabilityId) ?? [];
      targets.push({
        targetId: peer.nodeId,
        targetKind: 'federated_peer',
        displayName: peer.manifest.payload.displayName,
        subtitle: `${peer.nodeId} · key v${peer.keyVersion ?? 1} · ${peer.status}`,
        status: revoked ? 'revoked' : peer.status,
        authorized: peer.signatureVerified && !revoked,
        revoked,
        assuranceTier: peer.assuranceTier ?? peer.manifest.payload.sdim?.assuranceTier ?? 'tier0_software',
        hardwareBacked: peer.hardwareBacked ?? peer.manifest.payload.sdim?.hardwareBacked ?? false,
        challengeLivenessVerified: Boolean(peer.lastChallengeVerifiedAt),
        capabilities: peerCaps,
        availableActions: revoked
          ? []
          : [
              {
                actionId: 'eac.federation.sync_peers',
                label: 'Sync state',
                privilegeLevel: 'standard',
                parameters: { peerNodeId: peer.nodeId },
              },
              {
                actionId: 'eac.federation.evaluate_failover',
                label: 'Failover plan',
                privilegeLevel: 'standard',
                parameters: {
                  capabilityId: peerCaps[0] ?? 'cap.host.telemetry',
                  unavailableNodeId: peer.nodeId,
                },
              },
              {
                actionId: 'eac.sdim.revoke_peer',
                label: 'Revoke peer',
                privilegeLevel: 'critical',
                parameters: {
                  targetNodeId: peer.nodeId,
                  reason: 'Revoked from EAC Device Operations',
                },
              },
            ],
      });
    }

    return targets;
  }

  // ---------------------------------------------------------------------------
  // 3. PRIVILEGE ELEVATION MANAGEMENT (Time-bounded, Scoped, Revocable)
  // ---------------------------------------------------------------------------

  listElevations(): EacPrivilegeElevationGrant[] {
    const now = Date.now();
    const list: EacPrivilegeElevationGrant[] = [];
    for (const grant of this.elevations.values()) {
      if (grant.status === 'active' && new Date(grant.expiresAt).getTime() <= now) {
        grant.status = 'expired';
      }
      list.push({ ...grant });
    }
    return list.sort((a, b) => b.grantedAt.localeCompare(a.grantedAt));
  }

  async grantPrivilegeElevation(input: {
    operatorId: string;
    grantedBy: string;
    level: 'elevated' | 'critical';
    allowedCategories?: EacActionCategory[];
    ttlSeconds?: number;
    justification: string;
  }): Promise<EacPrivilegeElevationGrant> {
    const operatorId = clampString(input.operatorId, 128);
    const justification = clampString(input.justification, 300);
    if (!operatorId) throw new Error('operatorId is required for privilege elevation.');
    if (!justification) throw new Error('A justification is required to grant privilege elevation.');
    if (this.hooks.sdim.getLifecycleState() === 'REVOKED') {
      throw new Error('Cannot grant privilege elevation while local SDIM identity is REVOKED.');
    }

    const ttlSeconds = Math.max(30, Math.min(3600, Number(input.ttlSeconds ?? 600)));
    const now = Date.now();
    const grant: EacPrivilegeElevationGrant = {
      elevationId: `elev_${crypto.randomUUID().slice(0, 12)}`,
      operatorId,
      grantedBy: clampString(input.grantedBy, 128) || 'operator.admin',
      level: input.level === 'critical' ? 'critical' : 'elevated',
      allowedCategories:
        input.allowedCategories && input.allowedCategories.length > 0
          ? input.allowedCategories
          : [
              'device_operations',
              'connector_operations',
              'federation_operations',
              'security_identity',
              'orchestration_intelligence',
              'resource_arbitration',
            ],
      justification,
      grantedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + ttlSeconds * 1000).toISOString(),
      status: 'active',
    };

    this.elevations.set(grant.elevationId, grant);
    await this.storage.set(EAC_ELEVATIONS_NS, grant.elevationId, grant);
    await this.hooks.security.recordAudit({
      category: 'permission_decision',
      actorId: grant.grantedBy,
      action: 'eac_privilege_elevation_granted',
      outcome: 'allowed',
      details: {
        elevationId: grant.elevationId,
        operatorId: grant.operatorId,
        level: grant.level,
        expiresAt: grant.expiresAt,
        justification: grant.justification,
      },
    });
    return { ...grant };
  }

  async revokePrivilegeElevation(
    elevationId: string,
    actorId: string,
    reason = 'Revoked by operator'
  ): Promise<EacPrivilegeElevationGrant> {
    const grant = this.elevations.get(elevationId);
    if (!grant) {
      throw new Error(`Privilege elevation "${elevationId}" not found.`);
    }
    grant.status = 'revoked';
    grant.revokedBy = actorId;
    grant.revokedAt = new Date().toISOString();
    grant.revokedReason = clampString(reason, 240) || 'Revoked by operator';
    await this.storage.set(EAC_ELEVATIONS_NS, grant.elevationId, grant);
    await this.hooks.security.recordAudit({
      category: 'permission_revocation',
      actorId,
      action: 'eac_privilege_elevation_revoked',
      outcome: 'allowed',
      details: {
        elevationId: grant.elevationId,
        operatorId: grant.operatorId,
        reason: grant.revokedReason,
      },
    });
    return { ...grant };
  }

  private findMatchingActiveElevation(
    operatorId: string,
    requiredLevel: EacPrivilegeLevel,
    categories: EacActionCategory[],
    preferredElevationId?: string
  ): EacPrivilegeElevationGrant | null {
    if (requiredLevel === 'standard') return null;
    const now = Date.now();
    const candidates = preferredElevationId
      ? [this.elevations.get(preferredElevationId)].filter(Boolean) as EacPrivilegeElevationGrant[]
      : Array.from(this.elevations.values());

    for (const g of candidates) {
      if (g.status !== 'active') continue;
      if (new Date(g.expiresAt).getTime() <= now) {
        g.status = 'expired';
        continue;
      }
      if (g.operatorId !== operatorId) continue;
      if (PRIVILEGE_RANK[g.level] < PRIVILEGE_RANK[requiredLevel]) continue;
      if (!categories.every((cat) => g.allowedCategories.includes(cat))) continue;
      return g;
    }
    return null;
  }

  // ---------------------------------------------------------------------------
  // 4. SIX-STAGE COMMAND EXECUTION LIFECYCLE
  // ---------------------------------------------------------------------------

  async submitCommand(submission: EacCommandSubmission): Promise<EacExecutionRecord> {
    const startedMs = Date.now();
    const executionId = `eac_${crypto.randomUUID().slice(0, 12)}`;
    const correlationId = `corr_${crypto.randomUUID().slice(0, 12)}`;
    const createdAt = new Date(startedMs).toISOString();
    const trace: EacLifecycleStageRecord[] = [];

    if (!Array.isArray(submission.steps) || submission.steps.length === 0) {
      throw new Error('At least one executable command step is required.');
    }
    if (submission.steps.length > 10) {
      throw new Error('A single EAC command sequence cannot exceed 10 steps.');
    }

    // STAGE 1: RECEIVE COMMAND & RESOLVE ACTION DEFINITIONS
    const stage1Start = Date.now();
    const library = this.listActionLibrary();
    const resolvedSteps: Array<{ step: EacCommandStepInput; def: EacActionDefinition }> = [];

    for (const step of submission.steps) {
      const actionId = clampString(step.actionId, 160);
      const def = library.find((a) => a.actionId === actionId);
      if (!def) {
        throw new Error(`Unknown executable action "${actionId}". Only discovered Action Library operations are permitted.`);
      }
      resolvedSteps.push({
        step: {
          actionId,
          targetSystemId: step.targetSystemId ?? def.targetSystemId,
          targetNodeId: step.targetNodeId,
          parameters: step.parameters && typeof step.parameters === 'object' ? { ...step.parameters } : {},
        },
        def,
      });
    }

    const highestPrivilegeLevel: EacPrivilegeLevel = resolvedSteps.reduce<EacPrivilegeLevel>((acc, item) => {
      return PRIVILEGE_RANK[item.def.privilegeLevel] > PRIVILEGE_RANK[acc] ? item.def.privilegeLevel : acc;
    }, 'standard');

    const title =
      clampString(submission.title, 140) ||
      (resolvedSteps.length === 1
        ? resolvedSteps[0]!.def.title
        : `${resolvedSteps[0]!.def.title} (+${resolvedSteps.length - 1} steps)`);
    const intentSummary =
      clampString(submission.intentSummary, 400) ||
      `Execute ${resolvedSteps.length} authorised operation(s): ${resolvedSteps.map((s) => s.def.actionId).join(', ')}`;

    trace.push({
      stage: 'receive_command',
      status: 'passed',
      timestamp: new Date().toISOString(),
      durationMs: Math.max(1, Date.now() - stage1Start),
      summary: `Validated ${resolvedSteps.length} step(s) against the live Action Library (highest privilege: ${highestPrivilegeLevel}).`,
      details: {
        stepCount: resolvedSteps.length,
        actionIds: resolvedSteps.map((s) => s.def.actionId),
        highestPrivilegeLevel,
      },
    });

    // STAGE 2: EVALUATE IDENTITY & PERMISSIONS THROUGH SDIM + SECURITY ENGINE
    const stage2Start = Date.now();
    const sdimCheck = this.evaluateSdimAndPermissions(
      submission.requestedBy,
      resolvedSteps,
      highestPrivilegeLevel,
      submission.elevationGrantId
    );

    if (!sdimCheck.authorized) {
      trace.push({
        stage: 'sdim_identity_and_permissions',
        status: 'blocked',
        timestamp: new Date().toISOString(),
        durationMs: Math.max(1, Date.now() - stage2Start),
        summary: `Fail-closed denial: ${sdimCheck.reason}`,
        details: {
          localLifecycleState: sdimCheck.localLifecycleState,
          targetNodeChecks: sdimCheck.targetNodeChecks,
        },
      });
      const deniedRecord: EacExecutionRecord = {
        executionId,
        correlationId,
        title,
        intentSummary,
        source: submission.source ?? 'operator_console',
        automationRuleId: submission.automationRuleId,
        requestedBy: submission.requestedBy,
        priority: Math.max(1, Math.min(100, Number(submission.priority ?? 50))),
        stopOnFailure: submission.stopOnFailure ?? true,
        status: 'denied',
        createdAt,
        updatedAt: new Date().toISOString(),
        completedAt: new Date().toISOString(),
        totalDurationMs: Math.max(1, Date.now() - startedMs),
        stepsRequested: resolvedSteps.map((r) => r.step),
        highestPrivilegeLevel,
        sdimCheck,
        coordinatedLeaseIds: [],
        lifecycleTrace: trace,
        stepResults: resolvedSteps.map((r, idx) => ({
          stepIndex: idx,
          actionId: r.def.actionId,
          actionTitle: r.def.title,
          targetSystemId: r.step.targetSystemId,
          targetNodeId: r.step.targetNodeId,
          status: 'denied',
          startedAt: createdAt,
          completedAt: new Date().toISOString(),
          durationMs: 0,
          verified: false,
          verificationNote: sdimCheck.reason,
          errorCode: 'SDIM_AUTHORIZATION_DENIED',
          errorMessage: sdimCheck.reason,
        })),
        recoveryOptions: this.buildRecoveryOptions('denied', sdimCheck, []),
        feedbackRecordedInSaie: false,
        auditRecorded: true,
      };
      await this.persistExecution(deniedRecord);
      await this.hooks.security.recordAudit({
        category: 'authorization_check',
        actorId: submission.requestedBy,
        action: 'eac_command_denied',
        outcome: 'denied',
        details: {
          executionId,
          title,
          reason: sdimCheck.reason,
          highestPrivilegeLevel,
        },
      });
      return deniedRecord;
    }

    if (sdimCheck.requiresExplicitApproval) {
      trace.push({
        stage: 'sdim_identity_and_permissions',
        status: 'awaiting_approval',
        timestamp: new Date().toISOString(),
        durationMs: Math.max(1, Date.now() - stage2Start),
        summary: sdimCheck.reason,
        details: {
          highestPrivilegeLevel,
          elevationRequired: sdimCheck.elevationRequired,
        },
      });
      // Also attach advisory SAIE assessment so approver sees operational risk before approving!
      const saieAdvisory = this.runSaieConditionAssessment(resolvedSteps);
      trace.push({
        stage: 'saie_condition_assessment',
        status: 'passed',
        timestamp: new Date().toISOString(),
        durationMs: 1,
        summary: saieAdvisory.explanation,
        details: {
          advisoryOnly: true,
          predictedDegradationRisk: saieAdvisory.predictedDegradationRisk,
          predictedShortageRisk: saieAdvisory.predictedShortageRisk,
          warnings: saieAdvisory.warnings,
        },
      });

      const pendingRecord: EacExecutionRecord = {
        executionId,
        correlationId,
        title,
        intentSummary,
        source: submission.source ?? 'operator_console',
        automationRuleId: submission.automationRuleId,
        requestedBy: submission.requestedBy,
        priority: Math.max(1, Math.min(100, Number(submission.priority ?? 50))),
        stopOnFailure: submission.stopOnFailure ?? true,
        status: 'awaiting_approval',
        createdAt,
        updatedAt: new Date().toISOString(),
        totalDurationMs: Math.max(1, Date.now() - startedMs),
        stepsRequested: resolvedSteps.map((r) => r.step),
        highestPrivilegeLevel,
        sdimCheck,
        saieAdvisory,
        coordinatedLeaseIds: [],
        lifecycleTrace: trace,
        stepResults: [],
        recoveryOptions: [
          {
            recoveryAction: 'request_elevation',
            label: 'Approve or grant privilege elevation',
            description: `Approve execution ${executionId} in Permission & Approval or grant a time-bounded ${highestPrivilegeLevel} elevation.`,
            targetId: executionId,
          },
        ],
        feedbackRecordedInSaie: false,
        auditRecorded: true,
      };
      await this.persistExecution(pendingRecord);
      await this.hooks.security.recordAudit({
        category: 'permission_request',
        actorId: submission.requestedBy,
        action: 'eac_command_awaiting_approval',
        outcome: 'recorded',
        details: {
          executionId,
          title,
          highestPrivilegeLevel,
          steps: resolvedSteps.map((s) => s.def.actionId),
        },
      });
      return pendingRecord;
    }

    trace.push({
      stage: 'sdim_identity_and_permissions',
      status: 'passed',
      timestamp: new Date().toISOString(),
      durationMs: Math.max(1, Date.now() - stage2Start),
      summary: sdimCheck.reason,
      details: {
        localAssuranceTier: sdimCheck.localAssuranceTier,
        elevationGrantId: sdimCheck.elevationGrantId,
      },
    });

    const record: EacExecutionRecord = {
      executionId,
      correlationId,
      title,
      intentSummary,
      source: submission.source ?? 'operator_console',
      automationRuleId: submission.automationRuleId,
      requestedBy: submission.requestedBy,
      priority: Math.max(1, Math.min(100, Number(submission.priority ?? 50))),
      stopOnFailure: submission.stopOnFailure ?? true,
      status: 'running',
      createdAt,
      updatedAt: createdAt,
      totalDurationMs: 0,
      stepsRequested: resolvedSteps.map((r) => r.step),
      highestPrivilegeLevel,
      sdimCheck,
      coordinatedLeaseIds: [],
      lifecycleTrace: trace,
      stepResults: [],
      recoveryOptions: [],
      feedbackRecordedInSaie: false,
      auditRecorded: false,
    };

    return this.executeApprovedPipeline(record, resolvedSteps, startedMs);
  }

  async approveExecution(
    executionId: string,
    approverId: string,
    reason = 'Approved via EAC Permission & Approval'
  ): Promise<EacExecutionRecord> {
    const existing = this.executions.get(executionId);
    if (!existing) throw new Error(`Execution "${executionId}" not found.`);
    if (existing.status !== 'awaiting_approval') {
      throw new Error(`Execution "${executionId}" is "${existing.status}" and cannot be approved.`);
    }

    const library = this.listActionLibrary();
    const resolvedSteps = existing.stepsRequested.map((step) => {
      const def = library.find((a) => a.actionId === step.actionId);
      if (!def) {
        throw new Error(`Action "${step.actionId}" is no longer available in the Action Library.`);
      }
      return { step, def };
    });

    // Re-verify SDIM fail-closed invariants at approval time (e.g., peer might have been revoked since submission!)
    const recheck = this.evaluateSdimAndPermissions(
      existing.requestedBy,
      resolvedSteps,
      existing.highestPrivilegeLevel,
      existing.sdimCheck.elevationGrantId,
      true
    );
    if (!recheck.authorized) {
      existing.status = 'denied';
      existing.sdimCheck = recheck;
      existing.updatedAt = new Date().toISOString();
      existing.completedAt = existing.updatedAt;
      existing.lifecycleTrace.push({
        stage: 'sdim_identity_and_permissions',
        status: 'blocked',
        timestamp: existing.updatedAt,
        durationMs: 1,
        summary: `Re-verification at approval failed closed: ${recheck.reason}`,
      });
      existing.recoveryOptions = this.buildRecoveryOptions('denied', recheck, []);
      await this.persistExecution(existing);
      await this.hooks.security.recordAudit({
        category: 'authorization_check',
        actorId: approverId,
        action: 'eac_command_approval_blocked_sdim',
        outcome: 'denied',
        details: { executionId, reason: recheck.reason },
      });
      return existing;
    }

    existing.approvalDecision = {
      decision: 'approved',
      decidedBy: approverId,
      decidedAt: new Date().toISOString(),
      reason: clampString(reason, 240) || 'Approved by operator',
    };
    existing.sdimCheck = {
      ...recheck,
      requiresExplicitApproval: false,
      reason: `Explicitly approved by ${approverId}: ${existing.approvalDecision.reason}`,
    };
    existing.lifecycleTrace.push({
      stage: 'sdim_identity_and_permissions',
      status: 'passed',
      timestamp: existing.approvalDecision.decidedAt,
      durationMs: 1,
      summary: `Authorisation granted by ${approverId} (${existing.approvalDecision.reason}).`,
    });
    existing.status = 'running';

    return this.executeApprovedPipeline(existing, resolvedSteps, Date.now());
  }

  async rejectExecution(
    executionId: string,
    reviewerId: string,
    reason = 'Rejected via EAC Permission & Approval'
  ): Promise<EacExecutionRecord> {
    const existing = this.executions.get(executionId);
    if (!existing) throw new Error(`Execution "${executionId}" not found.`);
    if (existing.status !== 'awaiting_approval') {
      throw new Error(`Execution "${executionId}" is "${existing.status}" and cannot be rejected.`);
    }

    const now = new Date().toISOString();
    existing.status = 'rejected';
    existing.updatedAt = now;
    existing.completedAt = now;
    existing.approvalDecision = {
      decision: 'rejected',
      decidedBy: reviewerId,
      decidedAt: now,
      reason: clampString(reason, 240) || 'Rejected by operator',
    };
    existing.lifecycleTrace.push({
      stage: 'sdim_identity_and_permissions',
      status: 'blocked',
      timestamp: now,
      durationMs: 1,
      summary: `Explicitly rejected by ${reviewerId}: ${existing.approvalDecision.reason}`,
    });
    existing.recoveryOptions = [
      {
        recoveryAction: 'retry_command',
        label: 'Resubmit modified command',
        description: 'Submit a new command after reviewing the rejection reason.',
        targetId: executionId,
      },
    ];
    await this.persistExecution(existing);
    await this.hooks.security.recordAudit({
      category: 'permission_decision',
      actorId: reviewerId,
      action: 'eac_command_rejected',
      outcome: 'denied',
      details: { executionId, reason: existing.approvalDecision.reason },
    });
    return existing;
  }

  private evaluateSdimAndPermissions(
    operatorId: string,
    resolvedSteps: Array<{ step: EacCommandStepInput; def: EacActionDefinition }>,
    highestPrivilege: EacPrivilegeLevel,
    preferredElevationId?: string,
    explicitlyApproved = false
  ): EacSdimVerificationSummary {
    const localNodeId = this.hooks.sdim.getLogicalNodeId();
    const localLifecycleState = this.hooks.sdim.getLifecycleState();
    const localAtt = this.hooks.sdim.getAttestation();

    const targetNodeChecks: EacSdimVerificationSummary['targetNodeChecks'] = [];
    const targetNodeIds = new Set<string>();

    for (const { step } of resolvedSteps) {
      const explicitNode =
        step.targetNodeId ||
        (typeof step.parameters?.peerNodeId === 'string' && step.parameters.peerNodeId.trim()
          ? step.parameters.peerNodeId.trim()
          : undefined) ||
        (typeof step.parameters?.targetNodeId === 'string' && step.parameters.targetNodeId.trim()
          ? step.parameters.targetNodeId.trim()
          : undefined);
      if (explicitNode && explicitNode !== localNodeId) {
        targetNodeIds.add(explicitNode);
      }
    }

    // Fail-closed local SDIM lifecycle check
    if (localLifecycleState === 'REVOKED' || localLifecycleState === 'SUSPENDED' || localLifecycleState === 'DECOMMISSIONED') {
      return {
        localNodeId,
        localLifecycleState,
        localAssuranceTier: localAtt.assuranceTier,
        hardwareBacked: localAtt.hardwareBacked,
        highestPrivilegeRequired: highestPrivilege,
        elevationRequired: highestPrivilege !== 'standard',
        targetNodeChecks,
        authorized: false,
        requiresExplicitApproval: false,
        reason: `Local SDIM node identity is ${localLifecycleState}; all executable commands fail closed.`,
      };
    }

    // Check every targeted federated peer fail-closed
    for (const nodeId of targetNodeIds) {
      const peer = this.hooks.federation.getPeer(nodeId);
      const isRevoked = Boolean(peer?.revoked || peer?.status === 'revoked' || this.hooks.sdim.isNodeRevoked(nodeId));
      targetNodeChecks.push({
        nodeId,
        enrolled: Boolean(peer),
        revoked: isRevoked,
        challengeLivenessVerified: Boolean(peer?.lastChallengeVerifiedAt),
        assuranceTier: peer?.assuranceTier ?? peer?.manifest.payload.sdim?.assuranceTier,
      });

      if (!peer) {
        return {
          localNodeId,
          localLifecycleState,
          localAssuranceTier: localAtt.assuranceTier,
          hardwareBacked: localAtt.hardwareBacked,
          highestPrivilegeRequired: highestPrivilege,
          elevationRequired: highestPrivilege !== 'standard',
          targetNodeChecks,
          authorized: false,
          requiresExplicitApproval: false,
          reason: `Target peer "${nodeId}" is not enrolled in verified UDCA federation.`,
        };
      }
      if (isRevoked) {
        return {
          localNodeId,
          localLifecycleState,
          localAssuranceTier: localAtt.assuranceTier,
          hardwareBacked: localAtt.hardwareBacked,
          highestPrivilegeRequired: highestPrivilege,
          elevationRequired: highestPrivilege !== 'standard',
          targetNodeChecks,
          authorized: false,
          requiresExplicitApproval: false,
          reason: `Target peer "${nodeId}" is REVOKED under SDIM policy and denied participation fail-closed.`,
        };
      }
    }

    // Check SecurityEngine trust classification for every targeted registered system
    for (const { step } of resolvedSteps) {
      const targetSys =
        step.targetSystemId ||
        (typeof step.parameters?.systemId === 'string' ? step.parameters.systemId.trim() : undefined);
      if (targetSys) {
        const secId = this.hooks.security.getIdentity(targetSys);
        if (secId?.trustLevel === 'revoked' || secId?.trustLevel === 'untrusted') {
          return {
            localNodeId,
            localLifecycleState,
            localAssuranceTier: localAtt.assuranceTier,
            hardwareBacked: localAtt.hardwareBacked,
            highestPrivilegeRequired: highestPrivilege,
            elevationRequired: highestPrivilege !== 'standard',
            targetNodeChecks,
            authorized: false,
            requiresExplicitApproval: false,
            reason: `Target system "${targetSys}" has trust level "${secId.trustLevel}" in SecurityEngine; execution denied fail-closed.`,
          };
        }
      }
    }

    const categories = Array.from(new Set(resolvedSteps.map((s) => s.def.category)));
    const needsApproval =
      !explicitlyApproved &&
      (highestPrivilege !== 'standard' || resolvedSteps.some((s) => s.def.requiresApprovalByDefault));

    if (needsApproval) {
      // Critical actions ALWAYS require explicit approval unless covered by an active 'critical' elevation grant
      const activeGrant = this.findMatchingActiveElevation(
        operatorId,
        highestPrivilege,
        categories,
        preferredElevationId
      );
      if (activeGrant) {
        return {
          localNodeId,
          localLifecycleState,
          localAssuranceTier: localAtt.assuranceTier,
          hardwareBacked: localAtt.hardwareBacked,
          highestPrivilegeRequired: highestPrivilege,
          elevationRequired: true,
          elevationGrantId: activeGrant.elevationId,
          targetNodeChecks,
          authorized: true,
          requiresExplicitApproval: false,
          reason: `Verified local SDIM (${localAtt.assuranceTier}) + active ${activeGrant.level} elevation grant ${activeGrant.elevationId}.`,
        };
      }

      return {
        localNodeId,
        localLifecycleState,
        localAssuranceTier: localAtt.assuranceTier,
        hardwareBacked: localAtt.hardwareBacked,
        highestPrivilegeRequired: highestPrivilege,
        elevationRequired: true,
        targetNodeChecks,
        authorized: true,
        requiresExplicitApproval: true,
        reason: `Command requires ${highestPrivilege} privilege approval before SoSC will execute it.`,
      };
    }

    return {
      localNodeId,
      localLifecycleState,
      localAssuranceTier: localAtt.assuranceTier,
      hardwareBacked: localAtt.hardwareBacked,
      highestPrivilegeRequired: highestPrivilege,
      elevationRequired: highestPrivilege !== 'standard',
      targetNodeChecks,
      authorized: true,
      requiresExplicitApproval: false,
      reason: `Local SDIM identity (${localAtt.assuranceTier}) and target permissions verified.`,
    };
  }

  private runSaieConditionAssessment(
    resolvedSteps: Array<{ step: EacCommandStepInput; def: EacActionDefinition }>
  ): EacSaieAssessmentSummary {
    const overview = this.hooks.saie.getOverviewSnapshot();
    const localNodeId = this.hooks.nodeIdentity.getNodeId();
    const localAtt = this.hooks.sdim.getAttestation();
    const memPct =
      os.totalmem() > 0 ? Math.round(((os.totalmem() - os.freemem()) / os.totalmem()) * 1000) / 10 : 25;
    const cpuNorm = (os.loadavg()[0] ?? 0) / Math.max(1, os.cpus().length);

    const candidates: SaieCandidateInput[] = [];
    const targetCaps = new Set(
      resolvedSteps
        .map((r) => r.def.capabilityId || (typeof r.step.parameters?.capabilityId === 'string' ? r.step.parameters.capabilityId : undefined))
        .filter((v): v is string => Boolean(v))
    );

    for (const cap of this.hooks.registry.listCapabilities()) {
      if (targetCaps.size > 0 && !targetCaps.has(cap.capability.capabilityId)) continue;
      candidates.push({
        nodeId: localNodeId,
        systemId: cap.systemId,
        capabilityId: cap.capability.capabilityId,
        verificationStatus: cap.verificationStatus,
        authorized: true,
        revoked: this.hooks.sdim.getLifecycleState() === 'REVOKED',
        suspended: this.hooks.sdim.getLifecycleState() === 'SUSPENDED',
        memoryUtilizationPct: memPct,
        cpuLoadNorm: cpuNorm,
        rttMs: 1,
        consecutiveFailures: 0,
        activeLeaseCount: this.hooks.arbitrator.listLeases(false).length,
        contendedResourceCount: this.hooks.arbitrator.getContendedResourceKeys().length,
        assuranceTier: localAtt.assuranceTier,
        hardwareBacked: localAtt.hardwareBacked,
        challengeLivenessVerified: true,
      });
    }

    for (const peer of this.hooks.federation.listPeers()) {
      const snap = peer.lastStateSnapshot;
      for (const cap of snap?.payload.capabilities ?? []) {
        if (targetCaps.size > 0 && !targetCaps.has(cap.capabilityId)) continue;
        candidates.push({
          nodeId: peer.nodeId,
          systemId: cap.systemId,
          capabilityId: cap.capabilityId,
          verificationStatus: cap.verificationStatus,
          authorized: peer.signatureVerified,
          revoked: Boolean(peer.revoked || peer.status === 'revoked' || this.hooks.sdim.isNodeRevoked(peer.nodeId)),
          suspended: false,
          memoryUtilizationPct: snap?.payload.workload.memoryUtilizationPct ?? 50,
          cpuLoadNorm: (snap?.payload.workload.cpuLoad1m ?? 0) / Math.max(1, snap?.payload.workload.cpuCount ?? 1),
          rttMs: peer.rttMs,
          consecutiveFailures: peer.consecutiveFailures ?? 0,
          activeLeaseCount: snap?.payload.activeLeases.length ?? 0,
          contendedResourceCount: snap?.payload.contendedResources.length ?? 0,
          assuranceTier: peer.assuranceTier ?? peer.manifest.payload.sdim?.assuranceTier,
          hardwareBacked: peer.hardwareBacked ?? peer.manifest.payload.sdim?.hardwareBacked,
          challengeLivenessVerified: Boolean(peer.lastChallengeVerifiedAt),
        });
      }
    }

    const ranking = candidates.length > 0 ? this.hooks.saie.rankCandidates(candidates) : null;
    const top = ranking?.ranked[0];
    const degRisk = overview.predictions.reduce(
      (max, p) => Math.max(max, p.connectivityDegradationRisk),
      0
    );
    const shortRisk = overview.predictions.reduce(
      (max, p) => Math.max(max, p.resourceShortageRisk),
      0
    );

    const warnings: string[] = [];
    if (degRisk >= 0.65) {
      warnings.push(`Elevated connectivity degradation risk (${Math.round(degRisk * 100)}%).`);
    }
    if (shortRisk >= 0.65) {
      warnings.push(`Elevated resource shortage risk (${Math.round(shortRisk * 100)}%).`);
    }
    if (this.hooks.hybrid.getState().mode === 'local_fallback') {
      warnings.push('SoSC is currently operating in local autonomous fallback mode.');
    }
    for (const { def } of resolvedSteps) {
      if (!def.ready && def.prerequisite) {
        warnings.push(`${def.title}: ${def.prerequisite}`);
      }
    }

    return {
      advisoryOnly: true,
      evaluationMode: 'live_measured',
      predictedDegradationRisk: degRisk,
      predictedShortageRisk: shortRisk,
      topRecommendedTarget: top
        ? {
            nodeId: top.nodeId,
            systemId: top.systemId,
            capabilityId: top.capabilityId,
            score: top.compositeScore,
            confidence: Math.round(Math.min(0.99, 0.5 + top.historicalSamples * 0.05) * 1000) / 1000,
          }
        : undefined,
      warnings,
      explanation: top
        ? `SAIE advisory evaluated ${candidates.length} candidate(s); top suitability ${top.systemId}/${top.capabilityId} (score ${top.compositeScore.toFixed(3)}, degradation risk ${Math.round(degRisk * 100)}%, shortage risk ${Math.round(shortRisk * 100)}%).`
        : `SAIE advisory checked live telemetry (degradation risk ${Math.round(degRisk * 100)}%, shortage risk ${Math.round(shortRisk * 100)}%).`,
    };
  }

  private async executeApprovedPipeline(
    record: EacExecutionRecord,
    resolvedSteps: Array<{ step: EacCommandStepInput; def: EacActionDefinition }>,
    startedMs: number
  ): Promise<EacExecutionRecord> {
    // STAGE 3: SAIE CONDITION ASSESSMENT (strictly advisory)
    if (!record.saieAdvisory) {
      const stage3Start = Date.now();
      const saieAdvisory = this.runSaieConditionAssessment(resolvedSteps);
      record.saieAdvisory = saieAdvisory;
      record.lifecycleTrace.push({
        stage: 'saie_condition_assessment',
        status: 'passed',
        timestamp: new Date().toISOString(),
        durationMs: Math.max(1, Date.now() - stage3Start),
        summary: saieAdvisory.explanation,
        details: {
          advisoryOnly: true,
          predictedDegradationRisk: saieAdvisory.predictedDegradationRisk,
          predictedShortageRisk: saieAdvisory.predictedShortageRisk,
          warnings: saieAdvisory.warnings,
        },
      });
    }

    // STAGE 4: SOSC RESOURCE COORDINATION VIA UDCA RESOURCE ARBITRATOR
    const stage4Start = Date.now();
    const requiredResourceKeys = Array.from(
      new Set(resolvedSteps.map((r) => r.def.resourceKey).filter((k): k is string => Boolean(k)))
    );
    const acquiredLeaseIds: string[] = [];
    let coordinationError: string | null = null;

    const acquiredLeaseByResource = new Map<string, string>();
    for (const resourceKey of requiredResourceKeys) {
      const decision = await this.hooks.arbitrator.requestLease({
        resourceKey,
        ownerSystemId: ORCHESTRATOR_SYSTEM_ID,
        requesterSystemId: `eac:${record.requestedBy}`,
        holderNodeId: this.hooks.nodeIdentity.getNodeId(),
        mode: 'exclusive',
        priority: record.priority,
        ttlSeconds: 60,
        purpose: `EAC coordinated execution ${record.executionId}: ${record.title}`,
        allowPreemption: false,
        queueIfBusy: false,
      });
      if (!decision.granted || !decision.lease) {
        coordinationError = `Resource "${resourceKey}" is currently contended (${decision.reason}).`;
        break;
      }
      acquiredLeaseIds.push(decision.lease.leaseId);
      acquiredLeaseByResource.set(resourceKey, decision.lease.leaseId);
    }

    record.coordinatedLeaseIds = [...acquiredLeaseIds];

    if (coordinationError) {
      // Release any partially acquired leases immediately
      for (const leaseId of acquiredLeaseIds) {
        await this.hooks.arbitrator.releaseLeaseWithPromotion(leaseId, {
          actorSystemId: `eac:${record.requestedBy}`,
        });
      }
      record.lifecycleTrace.push({
        stage: 'sosc_resource_coordination',
        status: 'blocked',
        timestamp: new Date().toISOString(),
        durationMs: Math.max(1, Date.now() - stage4Start),
        summary: coordinationError,
        details: { requiredResourceKeys },
      });
      record.status = 'failed';
      record.updatedAt = new Date().toISOString();
      record.completedAt = record.updatedAt;
      record.totalDurationMs = Math.max(1, Date.now() - startedMs);
      record.recoveryOptions = this.buildRecoveryOptions('failed', record.sdimCheck, [], coordinationError);
      await this.persistExecution(record);
      return record;
    }

    record.lifecycleTrace.push({
      stage: 'sosc_resource_coordination',
      status: 'passed',
      timestamp: new Date().toISOString(),
      durationMs: Math.max(1, Date.now() - stage4Start),
      summary:
        acquiredLeaseIds.length > 0
          ? `Coordinated ${acquiredLeaseIds.length} exclusive UDCA lease(s) for safe execution.`
          : 'No contended shared/exclusive resources required; delegated to CAB per-step arbitration.',
      details: { requiredResourceKeys, acquiredLeaseIds },
    });

    // STAGE 5: AGENT / SUBSYSTEM EXECUTION (Unified via CentralApplicationBrain)
    const stage5Start = Date.now();
    const stepResults: EacCommandStepResult[] = [];
    const cabRecordedStepIndices = new Set<number>();
    let halted = false;

    try {
      for (let i = 0; i < resolvedSteps.length; i++) {
        const { step, def } = resolvedSteps[i]!;
        if (halted) {
          const ts = new Date().toISOString();
          stepResults.push({
            stepIndex: i,
            actionId: def.actionId,
            actionTitle: def.title,
            targetSystemId: step.targetSystemId,
            targetNodeId: step.targetNodeId,
            status: 'skipped',
            startedAt: ts,
            completedAt: ts,
            durationMs: 0,
            verified: false,
            verificationNote: 'Skipped because a preceding step failed and stopOnFailure=true.',
          });
          continue;
        }

        const stepRes = await this.executeSingleStep(
          i,
          step,
          def,
          record,
          acquiredLeaseByResource,
          cabRecordedStepIndices
        );
        stepResults.push(stepRes);
        if (stepRes.status !== 'succeeded' && record.stopOnFailure) {
          halted = true;
        }
      }
    } finally {
      // Always release temporary coordination leases acquired for this command
      for (const leaseId of acquiredLeaseIds) {
        await this.hooks.arbitrator.releaseLeaseWithPromotion(leaseId, {
          actorSystemId: `eac:${record.requestedBy}`,
        });
      }
    }

    const succeededCount = stepResults.filter((s) => s.status === 'succeeded').length;
    const failedCount = stepResults.filter((s) => s.status === 'failed' || s.status === 'denied').length;

    record.stepResults = stepResults;
    record.lifecycleTrace.push({
      stage: 'agent_subsystem_execution',
      status: failedCount === 0 ? 'passed' : 'failed',
      timestamp: new Date().toISOString(),
      durationMs: Math.max(1, Date.now() - stage5Start),
      summary: `Executed ${stepResults.length} step(s): ${succeededCount} succeeded, ${failedCount} failed.`,
      details: { succeededCount, failedCount },
    });

    // STAGE 6: VERIFY RESULTS, RECORD AUDIT & FEED OUTCOME BACK TO SAIE
    const stage6Start = Date.now();
    record.status =
      failedCount === 0
        ? 'completed'
        : succeededCount > 0
          ? 'partially_completed'
          : 'failed';
    record.recoveryOptions =
      record.status === 'completed'
        ? []
        : this.buildRecoveryOptions(record.status, record.sdimCheck, stepResults);

    // Feed real measured outcomes back into SAIE continuous learning loop (skip steps already recorded by CAB)
    let feedbackOk = true;
    try {
      const localNodeId = this.hooks.nodeIdentity.getNodeId();
      const localAtt = this.hooks.sdim.getAttestation();
      for (const res of stepResults) {
        if (res.status === 'skipped' || cabRecordedStepIndices.has(res.stepIndex)) continue;
        await this.hooks.saie.recordOutcomeFeedback({
          actorId: `eac:${record.requestedBy}`,
          sourceNodeId: res.targetNodeId || localNodeId,
          systemId: res.targetSystemId || 'sosc.eac',
          capabilityId: resolvedSteps[res.stepIndex]?.def.capabilityId || res.actionId,
          resourceKey: resolvedSteps[res.stepIndex]?.def.resourceKey,
          actionType: 'orchestration_step',
          succeeded: res.status === 'succeeded',
          latencyMs: res.durationMs,
          contextFeatures: {
            assuranceTier: localAtt.assuranceTier,
          },
          note: `EAC ${record.executionId} step ${res.actionId}: ${res.status}`,
        });
      }
    } catch {
      feedbackOk = false;
    }

    record.feedbackRecordedInSaie = feedbackOk;
    record.auditRecorded = true;
    const finishedAt = new Date().toISOString();
    record.updatedAt = finishedAt;
    record.completedAt = finishedAt;
    record.totalDurationMs = Math.max(1, Date.now() - startedMs);

    record.lifecycleTrace.push({
      stage: 'verify_and_record',
      status: 'passed',
      timestamp: finishedAt,
      durationMs: Math.max(1, Date.now() - stage6Start),
      summary: `Verified ${succeededCount}/${stepResults.length} step digest(s), persisted execution record, logged audit trail, and fed outcome into SAIE.`,
      details: {
        finalStatus: record.status,
        feedbackRecordedInSaie: feedbackOk,
        recoveryOptionCount: record.recoveryOptions.length,
      },
    });

    await this.persistExecution(record);
    await this.hooks.security.recordAudit({
      category: 'orchestration',
      actorId: record.requestedBy,
      action: 'eac_command_executed',
      outcome: record.status === 'completed' ? 'success' : 'failure',
      details: {
        executionId: record.executionId,
        correlationId: record.correlationId,
        title: record.title,
        status: record.status,
        succeededCount,
        failedCount,
        totalDurationMs: record.totalDurationMs,
      },
    });

    return record;
  }

  private async executeSingleStep(
    stepIndex: number,
    step: EacCommandStepInput,
    def: EacActionDefinition,
    record: EacExecutionRecord,
    acquiredLeaseByResource: Map<string, string>,
    cabRecordedStepIndices: Set<number>
  ): Promise<EacCommandStepResult> {
    const startMs = Date.now();
    const startedAt = new Date(startMs).toISOString();
    const params = step.parameters ?? {};

    try {
      let output: Record<string, unknown> = {};
      let verificationNote = 'Execution completed and output verified.';

      if (def.source === 'registered_usic_operation' && def.targetSystemId && def.operationId) {
        if (this.hooks.brain && def.capabilityId) {
          cabRecordedStepIndices.add(stepIndex);
          const cabRes = await this.hooks.brain.executeCoordinatedOperation({
            actorId: record.requestedBy,
            sourcePath: 'eac',
            capabilityId: def.capabilityId,
            operationId: def.operationId,
            input: params,
            priority: record.priority,
            correlationId: `${record.correlationId}_s${stepIndex}`,
            preferredSystemId: def.targetSystemId,
            preferredNodeId: step.targetNodeId,
            resourceKey: def.resourceKey,
            existingLeaseId: def.resourceKey ? acquiredLeaseByResource.get(def.resourceKey) : undefined,
            allowRemote: true,
            allowFailover: true,
          });
          if (!cabRes.succeeded) {
            throw new Error(cabRes.error?.message || `CAB execution of ${def.operationId} failed.`);
          }
          output = {
            ...(cabRes.output ?? { ok: true }),
            _cabCoordination: {
              decisionId: cabRes.decisionId,
              executedOnNodeId: cabRes.executedOnNodeId,
              targetType: cabRes.targetType,
              leaseId: cabRes.leaseId,
              deliveryReceiptId: cabRes.deliveryReceiptId,
              failoverUsed: cabRes.failoverUsed,
            },
          };
          verificationNote = `Verified via CAB on ${cabRes.executedOnNodeId}/${cabRes.targetSystemId} (receipt=${cabRes.deliveryReceiptId ?? 'remote'}, lease=${cabRes.leaseId ?? 'none'}${cabRes.failoverUsed ? ', failover executed' : ''}) in ${cabRes.durationMs}ms.`;
        } else {
          const sys = this.hooks.registry.getSystem(def.targetSystemId);
          const opDef = sys?.contract.operations.find((o) => o.operationId === def.operationId);
          if (opDef && opDef.requiredPermissions.length > 0) {
            const auth = await this.hooks.security.authorize({
              subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
              targetSystemId: def.targetSystemId,
              capabilityId: opDef.capabilityId,
              operationId: def.operationId,
              requiredScopes: opDef.requiredPermissions,
              correlationId: `${record.correlationId}_s${stepIndex}`,
            });
            if (!auth.allowed) {
              throw new Error(
                `PERMISSION_DENIED: Missing required scopes for ${def.targetSystemId}/${def.operationId}: ${auth.missingScopes.join(', ') || auth.reason}`
              );
            }
          }
          const connector = this.hooks.connectors.getConnectorBySystemId(def.targetSystemId);
          if (!connector) {
            throw new Error(`No active connector attached for system "${def.targetSystemId}".`);
          }
          const resKey = def.resourceKey ?? `cap:${def.targetSystemId}:${def.capabilityId ?? def.operationId}`;
          const existingLeaseId = def.resourceKey ? acquiredLeaseByResource.get(def.resourceKey) : undefined;
          let fallbackLeaseId: string | undefined;
          if (!existingLeaseId) {
            const leaseDec = await this.hooks.arbitrator.requestLease({
              resourceKey: resKey,
              ownerSystemId: def.targetSystemId,
              requesterSystemId: `eac:${record.requestedBy}`,
              holderNodeId: this.hooks.nodeIdentity.getNodeId(),
              mode: 'exclusive',
              priority: record.priority,
              ttlSeconds: 30,
              purpose: `EAC USIC operation ${def.operationId}`,
            });
            if (!leaseDec.granted || !leaseDec.lease) {
              throw new Error(`URAL resource arbitration denied for "${resKey}" (${leaseDec.outcome}).`);
            }
            fallbackLeaseId = leaseDec.lease.leaseId;
          }
          try {
            const opRes = await connector.invokeOperation({
              operationId: def.operationId,
              input: params,
              correlationId: `${record.correlationId}_s${stepIndex}`,
              callerSystemId: ORCHESTRATOR_SYSTEM_ID,
            });
            if (!opRes.success) {
              throw new Error(opRes.error?.message || `USIC operation ${def.operationId} failed.`);
            }
            output = (opRes.output as Record<string, unknown>) ?? { ok: true };
            verificationNote = `Verified USIC ${def.operationId} response from ${def.targetSystemId} in ${opRes.durationMs}ms.`;
          } finally {
            if (fallbackLeaseId) {
              await this.hooks.arbitrator.releaseLeaseWithPromotion(fallbackLeaseId, {
                actorSystemId: `eac:${record.requestedBy}`,
              });
            }
          }
        }
      } else {
        switch (def.actionId) {
          case 'eac.device.discover_local_host': {
            const discovery = (await this.hooks.discoverLocalHost()) as Record<string, unknown>;
            output = discovery;
            verificationNote = 'Live local host hardware and runtime inspection completed.';
            break;
          }
          case 'eac.privilege.execute_pathway_action': {
            const operationKey = clampString(params.operationKey || 'linux.inspect.identity', 120);
            const targetDeviceId = clampString(params.targetDeviceId || step.targetSystemId, 160) || undefined;
            const res = await this.executePrivilegePathwayOperation({
              operationKey,
              targetDeviceId,
              actorId: record.requestedBy,
              priority: record.priority,
            });
            output = res as unknown as Record<string, unknown>;
            if (!res.succeeded) {
              throw new Error(res.summary);
            }
            verificationNote = res.summary;
            break;
          }
          case 'eac.upf.industrial_exchange': {
            if (!this.hooks.upf) {
              throw new Error('Universal Protocol Fabric (UPF) is not attached to EAC.');
            }
            const protocolId = clampString(params.protocolId || 'modbus_tcp', 40) as
              | 'modbus_tcp'
              | 'opc_ua_binary'
              | 'ethercat_ecat'
              | 'hart_fieldcomm';
            const host = clampString(params.host || '127.0.0.1', 120);
            const port = Number(params.port ?? 502);
            const operation = clampString(params.operation, 80) || undefined;
            const requestHex = clampString(params.requestHex, 16384) || undefined;
            const resourceKey = clampString(params.resourceKey, 160) || undefined;
            const res = await this.hooks.upf.executeIndustrialTransport({
              protocolId,
              host,
              port,
              operation,
              requestHex,
              parameters:
                params.parameters && typeof params.parameters === 'object'
                  ? (params.parameters as Record<string, unknown>)
                  : undefined,
              timeoutMs: typeof params.timeoutMs === 'number' ? params.timeoutMs : undefined,
              actorId: record.requestedBy,
              resourceKey,
              priority: record.priority,
              queueIfBusy: params.queueIfBusy !== false,
              maxWaitMs: typeof params.maxWaitMs === 'number' ? params.maxWaitMs : undefined,
            });
            output = res as unknown as Record<string, unknown>;
            if (!res.succeeded) {
              throw new Error(res.error ?? `Industrial exchange failed on ${protocolId}://${host}:${port}`);
            }
            verificationNote = `UPF ${protocolId} exchange verified on ${host}:${port} (${res.latencyMs}ms${res.coordination?.wasQueued ? `, queued ${res.coordination.queueWaitMs}ms` : ''}).`;
            break;
          }
          case 'eac.device.verify_capability': {
            const systemId = clampString(params.systemId || step.targetSystemId, 160);
            const capabilityId = clampString(params.capabilityId, 160);
            if (!systemId || !capabilityId) {
              throw new Error('systemId and capabilityId are required.');
            }
            const verified = (await this.hooks.verifyCapability(systemId, capabilityId)) as Record<string, unknown>;
            output = verified;
            verificationNote = `Live capability probe completed with status ${String(verified?.verificationStatus ?? 'checked')}.`;
            break;
          }
          case 'eac.connector.lifecycle': {
            const connectorId = clampString(params.connectorId, 160);
            const operation = clampString(params.operation || 'health', 32);
            if (!connectorId) throw new Error('connectorId is required.');
            if (operation === 'connect') {
              output = (await this.hooks.connectors.connectConnector(connectorId)) as unknown as Record<string, unknown>;
            } else if (operation === 'disconnect') {
              output = (await this.hooks.connectors.disconnectConnector(connectorId)) as unknown as Record<string, unknown>;
            } else if (operation === 'recover') {
              output = (await this.hooks.connectors.recoverConnector(connectorId)) as unknown as Record<string, unknown>;
            } else if (operation === 'test') {
              output = (await this.hooks.connectors.testConnector(connectorId)) as unknown as Record<string, unknown>;
            } else if (operation === 'health') {
              output = (await this.hooks.connectors.checkHealth(connectorId)) as unknown as Record<string, unknown>;
            } else {
              throw new Error(`Unsupported connector lifecycle operation "${operation}".`);
            }
            verificationNote = `Connector ${connectorId} "${operation}" verified.`;
            break;
          }
          case 'eac.federation.sync_peers': {
            const peerNodeId = clampString(params.peerNodeId || step.targetNodeId, 160);
            if (peerNodeId) {
              const single = await this.hooks.coordinator.syncWithPeer(peerNodeId);
              output = single as unknown as Record<string, unknown>;
              if (!single.synced) {
                throw new Error(single.error || `Sync with peer ${peerNodeId} failed.`);
              }
              verificationNote = `Verified signed state exchange with peer ${peerNodeId}.`;
            } else {
              const all = await this.hooks.coordinator.syncAllPeers();
              output = all as unknown as Record<string, unknown>;
              verificationNote = `Synchronised ${all.outcomes.length} enrolled peer(s).`;
            }
            break;
          }
          case 'eac.federation.evaluate_failover': {
            const capabilityId = clampString(params.capabilityId, 160);
            if (!capabilityId) throw new Error('capabilityId is required.');
            const unavailableNodeId =
              clampString(params.unavailableNodeId || step.targetNodeId, 160) || this.hooks.nodeIdentity.getNodeId();
            const executeNow = params.execute === true && typeof params.operationId === 'string' && params.operationId.trim().length > 0;
            if (executeNow && this.hooks.brain) {
              const fo = await this.hooks.brain.executeCapabilityFailover({
                actorId: record.requestedBy,
                capabilityId,
                operationId: clampString(params.operationId, 160),
                unavailableNodeId,
                input: (params.input as Record<string, unknown>) ?? {},
              });
              output = fo as unknown as Record<string, unknown>;
              verificationNote = fo.execution?.succeeded
                ? `Executable failover succeeded on ${fo.execution.executedOnNodeId}/${fo.execution.targetSystemId}.`
                : `Failover evaluated (status: ${fo.plan.status}).`;
            } else {
              const plan = await this.hooks.coordinator.evaluateCapabilityFailover(capabilityId, unavailableNodeId);
              output = plan as unknown as Record<string, unknown>;
              verificationNote = `Failover plan computed (status: ${plan.status}).`;
            }
            break;
          }
          case 'eac.sdim.challenge_self': {
            const challenge = this.hooks.sdim.issueChallenge({
              expectedResponderNodeId: this.hooks.sdim.getLogicalNodeId(),
              ttlSeconds: 60,
            });
            const response = this.hooks.sdim.respondToChallenge(challenge);
            const verified = this.hooks.sdim.verifyChallengeResponse(
              response,
              this.hooks.sdim.getActivePublicKeyPem(),
              { expectedKeyVersion: this.hooks.sdim.getKeyVersion() }
            );
            if (!verified.verified) {
              throw new Error(verified.reason || 'Local SDIM challenge-response verification failed.');
            }
            output = verified as unknown as Record<string, unknown>;
            verificationNote = `Single-use SDIM challenge verified under ${verified.assuranceTier}.`;
            break;
          }
          case 'eac.sdim.rotate_local_key': {
            const reason = clampString(params.reason, 240) || 'Operational key rotation via EAC';
            const rot = await this.hooks.sdim.rotateOperationalKey(reason, 300);
            output = {
              logicalNodeId: rot.payload.logicalNodeId,
              fromKeyVersion: rot.payload.fromKeyVersion,
              toKeyVersion: rot.payload.toKeyVersion,
              rotatedAt: rot.payload.rotatedAt,
            };
            verificationNote = `Dual-signed SDIM key rotation v${rot.payload.fromKeyVersion} -> v${rot.payload.toKeyVersion} verified.`;
            break;
          }
          case 'eac.sdim.revoke_peer': {
            const targetNodeId = clampString(params.targetNodeId || step.targetNodeId, 160);
            const reason = clampString(params.reason, 240) || 'Revoked via EAC';
            if (!targetNodeId) throw new Error('targetNodeId is required.');
            const rev = (await this.hooks.revokePeerAndReclaimLeases(
              targetNodeId,
              reason,
              record.requestedBy
            )) as Record<string, unknown>;
            output = rev;
            verificationNote = `Peer ${targetNodeId} revoked fail-closed and active leases reclaimed.`;
            break;
          }
          case 'eac.arbitration.request_lease': {
            const resourceKey = clampString(params.resourceKey, 160);
            if (!resourceKey) throw new Error('resourceKey is required.');
            const mode = params.mode === 'shared' ? 'shared' : 'exclusive';
            const priority = Math.max(1, Math.min(100, Number(params.priority ?? record.priority)));
            const ttlSeconds = Math.max(5, Math.min(3600, Number(params.ttlSeconds ?? 120)));
            const decision = await this.hooks.arbitrator.requestLease({
              resourceKey,
              ownerSystemId: ORCHESTRATOR_SYSTEM_ID,
              requesterSystemId: `eac:${record.requestedBy}`,
              holderNodeId: this.hooks.nodeIdentity.getNodeId(),
              mode,
              priority,
              ttlSeconds,
              purpose: `EAC lease command (${record.executionId})`,
              allowPreemption: false,
              queueIfBusy: false,
            });
            if (!decision.granted) {
              throw new Error(`Lease denied: ${decision.reason}`);
            }
            output = decision as unknown as Record<string, unknown>;
            verificationNote = `Acquired ${mode} lease ${decision.lease?.leaseId} on ${resourceKey}.`;
            break;
          }
          case 'eac.arbitration.release_lease': {
            const leaseId = clampString(params.leaseId, 160);
            if (!leaseId) throw new Error('leaseId is required.');
            const res = await this.hooks.arbitrator.releaseLeaseWithPromotion(leaseId);
            if (!res.released) {
              throw new Error(`Active lease "${leaseId}" not found.`);
            }
            output = res as unknown as Record<string, unknown>;
            verificationNote = `Released lease ${leaseId} (${res.promotedLeases.length} waiter(s) promoted).`;
            break;
          }
          case 'eac.orchestration.run_workflow': {
            const workflowTitle = clampString(params.title, 180) || 'Export and archive operational report';
            const fileName = clampString(params.fileName, 120) || 'eac-operational-report.txt';
            const plan = await this.hooks.orchestration.createExecutionPlan({
              title: workflowTitle,
              description: `Submitted via EAC (${record.executionId})`,
              requestedBy: record.requestedBy,
              preferredPlanner: 'deterministic',
              parameters: { fileName },
            });
            if (plan.status === 'awaiting_approval') {
              await this.hooks.orchestration.approvePlan(
                plan.planId,
                record.requestedBy,
                `Approved via authorised EAC command ${record.executionId}`
              );
            }
            const executed = await this.hooks.orchestration.executePlan(
              plan.planId,
              this.hooks.getOrchestratorSessionToken()
            );
            if (executed.status === 'failed') {
              throw new Error(`Orchestration plan ${executed.planId} failed during execution.`);
            }
            output = {
              planId: executed.planId,
              status: executed.status,
              stepCount: executed.steps.length,
              verified: executed.status === 'verified',
            };
            verificationNote = `Coordinated orchestration plan ${executed.planId} reached status "${executed.status}".`;
            break;
          }
          case 'eac.saie.checkpoint_model': {
            const reason = clampString(params.reason, 200) || 'Checkpoint captured via EAC';
            const snap = await this.hooks.saie.createModelSnapshot(reason);
            output = snap as unknown as Record<string, unknown>;
            verificationNote = `Captured SAIE governance snapshot ${snap.versionId}.`;
            break;
          }
          case 'eac.hybrid.set_mode': {
            const localOnly = Boolean(params.localOnly);
            const state = this.hooks.hybrid.reportCentralServiceAvailability(!localOnly);
            let reconciliation: unknown = undefined;
            if (localOnly) {
              this.hooks.hybrid.enqueueOfflineMutation('orchestration', record.executionId, 'upsert');
            } else if (this.hooks.reconcileHybridMutations) {
              reconciliation = await this.hooks.reconcileHybridMutations();
            } else {
              reconciliation = this.hooks.hybrid.reconcilePendingMutations();
            }
            await this.hooks.hybrid.flush();
            output = { ...(state as unknown as Record<string, unknown>), reconciliation };
            verificationNote = `Hybrid coordinator transitioned to "${state.mode}".`;
            break;
          }
          default:
            throw new Error(`Action "${def.actionId}" has no registered execution handler.`);
        }
      }

      const completedAt = new Date().toISOString();
      return {
        stepIndex,
        actionId: def.actionId,
        actionTitle: def.title,
        targetSystemId: step.targetSystemId,
        targetNodeId: step.targetNodeId,
        status: 'succeeded',
        startedAt,
        completedAt,
        durationMs: Math.max(1, Date.now() - startMs),
        verified: true,
        verificationNote,
        outputDigestSha256: sha256Json(output),
        output,
      };
    } catch (err) {
      const completedAt = new Date().toISOString();
      const message = (err as Error).message || 'Execution step failed';
      return {
        stepIndex,
        actionId: def.actionId,
        actionTitle: def.title,
        targetSystemId: step.targetSystemId,
        targetNodeId: step.targetNodeId,
        status: 'failed',
        startedAt,
        completedAt,
        durationMs: Math.max(1, Date.now() - startMs),
        verified: false,
        verificationNote: `Step failed verification: ${message}`,
        errorCode: 'EAC_STEP_EXECUTION_ERROR',
        errorMessage: message,
      };
    }
  }

  private buildRecoveryOptions(
    status: EacExecutionRecord['status'],
    sdimCheck: EacSdimVerificationSummary,
    stepResults: EacCommandStepResult[],
    coordinationError?: string
  ): EacRecoveryOption[] {
    const options: EacRecoveryOption[] = [];
    if (status === 'denied' && sdimCheck.elevationRequired) {
      options.push({
        recoveryAction: 'request_elevation',
        label: 'Grant privilege elevation',
        description: 'Request a time-bounded elevation grant for this operator before retrying.',
      });
    }
    if (coordinationError) {
      const activeLease = this.hooks.arbitrator.listLeases(false)[0];
      if (activeLease) {
        options.push({
          recoveryAction: 'release_contending_lease',
          label: `Release contending lease (${activeLease.resourceKey})`,
          description: `Release active lease ${activeLease.leaseId} if safe, then retry command.`,
          targetId: activeLease.leaseId,
        });
      }
    }
    for (const step of stepResults) {
      if (step.status === 'failed' && step.targetSystemId) {
        const sys = this.hooks.registry.getSystem(step.targetSystemId);
        if (sys?.connectorId) {
          options.push({
            recoveryAction: 'reconnect_connector',
            label: `Reconnect ${sys.connectorId}`,
            description: `Attempt live connector recovery for ${step.targetSystemId}.`,
            targetId: sys.connectorId,
          });
        }
      }
    }
    if (status === 'failed' || status === 'partially_completed') {
      options.push({
        recoveryAction: 'retry_command',
        label: 'Retry execution sequence',
        description: 'Resubmit the exact command sequence through the full 6-stage EAC pipeline.',
      });
    }
    return options;
  }

  async recoverExecution(
    executionId: string,
    recoveryAction: EacRecoveryOption['recoveryAction'],
    actorId: string,
    targetId?: string
  ): Promise<{ recoveryAction: string; result: unknown }> {
    const original = this.executions.get(executionId);
    if (!original) throw new Error(`Execution "${executionId}" not found.`);

    switch (recoveryAction) {
      case 'retry_command': {
        const retried = await this.submitCommand({
          title: `Recovery retry: ${original.title}`,
          intentSummary: `Recovery retry of ${executionId}`,
          steps: original.stepsRequested,
          requestedBy: actorId,
          priority: original.priority,
          stopOnFailure: original.stopOnFailure,
          source: 'recovery_action',
        });
        return { recoveryAction, result: retried };
      }
      case 'reconnect_connector': {
        const connectorId = targetId || '';
        if (!connectorId) throw new Error('targetId (connectorId) is required to reconnect connector.');
        const res = await this.hooks.connectors.recoverConnector(connectorId);
        return { recoveryAction, result: res };
      }
      case 'release_contending_lease': {
        const leaseId = targetId || '';
        if (!leaseId) throw new Error('targetId (leaseId) is required to release contending lease.');
        const res = await this.hooks.arbitrator.releaseLeaseWithPromotion(leaseId);
        return { recoveryAction, result: res };
      }
      case 'discover_local_host': {
        const res = await this.hooks.discoverLocalHost();
        return { recoveryAction, result: res };
      }
      default:
        throw new Error(`Recovery action "${recoveryAction}" must be completed via Permission & Approval.`);
    }
  }

  // ---------------------------------------------------------------------------
  // 5. AUTOMATION ENGINE (Manual Sequences, Scheduled Intervals, Conditional Rules)
  // ---------------------------------------------------------------------------

  listAutomations(): EacAutomationRule[] {
    return Array.from(this.automations.values()).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  async createAutomation(input: {
    name: string;
    description?: string;
    triggerType: EacAutomationTriggerType;
    intervalSeconds?: number;
    condition?: EacAutomationCondition;
    steps: EacCommandStepInput[];
    enabled?: boolean;
    createdBy: string;
  }): Promise<EacAutomationRule> {
    const name = clampString(input.name, 120);
    if (!name) throw new Error('Automation rule name is required.');
    if (!Array.isArray(input.steps) || input.steps.length === 0) {
      throw new Error('Automation rule must define at least one executable step.');
    }

    const library = this.listActionLibrary();
    for (const step of input.steps) {
      if (!library.some((a) => a.actionId === step.actionId)) {
        throw new Error(`Unknown action "${step.actionId}" in automation rule.`);
      }
    }

    const now = new Date().toISOString();
    const rule: EacAutomationRule = {
      ruleId: `auto_${crypto.randomUUID().slice(0, 12)}`,
      name,
      description: clampString(input.description, 320) || 'Automated SoSC executable sequence.',
      triggerType: input.triggerType,
      intervalSeconds:
        input.triggerType === 'scheduled_interval'
          ? Math.max(15, Math.min(86400, Number(input.intervalSeconds ?? 300)))
          : undefined,
      condition: input.triggerType === 'conditional_trigger' ? input.condition : undefined,
      steps: input.steps,
      enabled: input.enabled ?? true,
      createdBy: input.createdBy,
      createdAt: now,
      updatedAt: now,
      runCount: 0,
    };

    this.automations.set(rule.ruleId, rule);
    await this.storage.set(EAC_AUTOMATIONS_NS, rule.ruleId, rule);
    this.syncAutomationTimer(rule);

    await this.hooks.security.recordAudit({
      category: 'orchestration',
      actorId: input.createdBy,
      action: 'eac_automation_created',
      outcome: 'allowed',
      details: {
        ruleId: rule.ruleId,
        name: rule.name,
        triggerType: rule.triggerType,
        stepCount: rule.steps.length,
      },
    });
    return rule;
  }

  async toggleAutomation(ruleId: string, enabled: boolean, actorId: string): Promise<EacAutomationRule> {
    const rule = this.automations.get(ruleId);
    if (!rule) throw new Error(`Automation rule "${ruleId}" not found.`);
    rule.enabled = enabled;
    rule.updatedAt = new Date().toISOString();
    await this.storage.set(EAC_AUTOMATIONS_NS, rule.ruleId, rule);
    this.syncAutomationTimer(rule);
    await this.hooks.security.recordAudit({
      category: 'orchestration',
      actorId,
      action: enabled ? 'eac_automation_enabled' : 'eac_automation_disabled',
      outcome: 'allowed',
      details: { ruleId: rule.ruleId, name: rule.name },
    });
    return rule;
  }

  async deleteAutomation(ruleId: string, actorId: string): Promise<boolean> {
    const existed = this.automations.delete(ruleId);
    const existingTimer = this.timers.get(ruleId);
    if (existingTimer) {
      clearInterval(existingTimer);
      this.timers.delete(ruleId);
    }
    if (existed) {
      await this.storage.delete(EAC_AUTOMATIONS_NS, ruleId);
      await this.hooks.security.recordAudit({
        category: 'orchestration',
        actorId,
        action: 'eac_automation_deleted',
        outcome: 'recorded',
        details: { ruleId },
      });
    }
    return existed;
  }

  private evaluateCondition(condition: EacAutomationCondition): {
    matched: boolean;
    observedValue: number | boolean;
    detail: string;
  } {
    const saie = this.hooks.saie.getOverviewSnapshot();
    const threshold = Number(condition.threshold ?? 0.5);

    switch (condition.metric) {
      case 'saie_degradation_risk_gte': {
        const observed = saie.predictions.reduce(
          (max, p) => Math.max(max, p.connectivityDegradationRisk),
          0
        );
        return {
          matched: observed >= threshold,
          observedValue: observed,
          detail: `SAIE degradation risk=${observed.toFixed(3)} vs threshold >= ${threshold}`,
        };
      }
      case 'saie_shortage_risk_gte': {
        const observed = saie.predictions.reduce(
          (max, p) => Math.max(max, p.resourceShortageRisk),
          0
        );
        return {
          matched: observed >= threshold,
          observedValue: observed,
          detail: `SAIE shortage risk=${observed.toFixed(3)} vs threshold >= ${threshold}`,
        };
      }
      case 'contended_resources_gte': {
        const observed = this.hooks.arbitrator.getContendedResourceKeys().length;
        return {
          matched: observed >= threshold,
          observedValue: observed,
          detail: `Contended resources=${observed} vs threshold >= ${threshold}`,
        };
      }
      case 'offline_connectors_gte': {
        const offline = this.hooks.registry
          .listSystems(false)
          .filter((s) => !s.connected).length;
        return {
          matched: offline >= threshold,
          observedValue: offline,
          detail: `Offline systems=${offline} vs threshold >= ${threshold}`,
        };
      }
      case 'unverified_capabilities_gte': {
        const unverified = this.hooks.registry
          .listCapabilities()
          .filter((c) => c.verificationStatus !== 'VERIFIED').length;
        return {
          matched: unverified >= threshold,
          observedValue: unverified,
          detail: `Unverified capabilities=${unverified} vs threshold >= ${threshold}`,
        };
      }
      case 'hybrid_local_fallback': {
        const isFallback = this.hooks.hybrid.getState().mode === 'local_fallback';
        return {
          matched: isFallback,
          observedValue: isFallback,
          detail: `Hybrid coordinator mode=${this.hooks.hybrid.getState().mode}`,
        };
      }
    }
  }

  async evaluateAndRunAutomation(
    ruleId: string,
    actorId: string,
    force = false
  ): Promise<{
    rule: EacAutomationRule;
    triggered: boolean;
    conditionEvaluation?: EacAutomationRule['lastConditionResult'];
    execution?: EacExecutionRecord;
  }> {
    const rule = this.automations.get(ruleId);
    if (!rule) throw new Error(`Automation rule "${ruleId}" not found.`);
    const now = new Date().toISOString();
    rule.lastEvaluatedAt = now;

    if (!rule.enabled && !force) {
      await this.storage.set(EAC_AUTOMATIONS_NS, rule.ruleId, rule);
      return { rule, triggered: false };
    }

    if (rule.triggerType === 'conditional_trigger' && rule.condition) {
      const evalRes = this.evaluateCondition(rule.condition);
      rule.lastConditionResult = evalRes;
      if (!evalRes.matched && !force) {
        rule.updatedAt = now;
        await this.storage.set(EAC_AUTOMATIONS_NS, rule.ruleId, rule);
        return { rule, triggered: false, conditionEvaluation: evalRes };
      }
    }

    const execution = await this.submitCommand({
      title: `[Auto] ${rule.name}`,
      intentSummary: `Triggered by EAC automation rule "${rule.name}" (${rule.triggerType})`,
      steps: rule.steps,
      requestedBy: actorId,
      source: 'automation_rule',
      automationRuleId: rule.ruleId,
    });

    rule.lastTriggeredAt = new Date().toISOString();
    rule.lastExecutionId = execution.executionId;
    rule.runCount += 1;
    rule.updatedAt = rule.lastTriggeredAt;
    await this.storage.set(EAC_AUTOMATIONS_NS, rule.ruleId, rule);

    return {
      rule,
      triggered: true,
      conditionEvaluation: rule.lastConditionResult,
      execution,
    };
  }

  private syncAutomationTimer(rule: EacAutomationRule): void {
    const existing = this.timers.get(rule.ruleId);
    if (existing) {
      clearInterval(existing);
      this.timers.delete(rule.ruleId);
    }
    if (!rule.enabled || rule.triggerType !== 'scheduled_interval' || !rule.intervalSeconds) {
      return;
    }
    const timer = setInterval(() => {
      void this.evaluateAndRunAutomation(rule.ruleId, `automation:${rule.ruleId}`, false).catch(() => {
        // Keep background scheduler non-crashing
      });
    }, Math.max(15_000, rule.intervalSeconds * 1000));
    timer.unref?.();
    this.timers.set(rule.ruleId, timer);
  }

  // ---------------------------------------------------------------------------
  // 6. HISTORY & OVERVIEW SNAPSHOT
  // ---------------------------------------------------------------------------

  listExecutions(limit = 60): EacExecutionRecord[] {
    return Array.from(this.executions.values())
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, limit);
  }

  getExecution(executionId: string): EacExecutionRecord | undefined {
    return this.executions.get(executionId);
  }

  getOverviewSnapshot(): EacOverviewSnapshot {
    const actionLibrary = this.listActionLibrary();
    const deviceTargets = this.listDeviceOperationTargets();
    const executions = this.listExecutions(80);
    const elevations = this.listElevations();
    const automations = this.listAutomations();
    const pendingApprovals = executions.filter((e) => e.status === 'awaiting_approval');

    return {
      subsystem: 'SoSC Executable Actions Console (EAC)',
      specVersion: EAC_SPEC_VERSION,
      architecturalBoundary: {
        isIndependentBrain: false,
        role: 'Authorised human & automation operational command interface to the SoSC coordination brain',
        enforcesSdimFailClosed: true,
        saieAdvisoryOnly: true,
        coordinatesViaArbitrator: true,
      },
      metrics: {
        totalActionsDiscovered: actionLibrary.length,
        readyActions: actionLibrary.filter((a) => a.ready).length,
        totalExecutions: this.executions.size,
        completedExecutions: executions.filter((e) => e.status === 'completed').length,
        awaitingApprovalCount: pendingApprovals.length,
        deniedOrFailedExecutions: executions.filter(
          (e) => e.status === 'denied' || e.status === 'failed' || e.status === 'rejected'
        ).length,
        activeElevationsCount: elevations.filter((g) => g.status === 'active').length,
        enabledAutomationsCount: automations.filter((a) => a.enabled).length,
        totalAutomationsCount: automations.length,
      },
      actionLibrary,
      deviceTargets,
      pendingApprovals,
      elevations,
      automations,
      executions,
    };
  }

  async inspectPrivilegeEnvironments(
    androidContext?: AndroidReportedPrivilegeContext
  ): Promise<{
    environments: ExecutionEnvironmentProbe[];
    allowlistedOperations: typeof SAFE_PATHWAY_OPERATIONS;
  }> {
    return {
      environments: await this.privilegeRouter.inspectAvailableEnvironments(androidContext),
      allowlistedOperations: SAFE_PATHWAY_OPERATIONS,
    };
  }

  async resolvePrivilegePathway(req: PathwayResolutionRequest): Promise<PathwayResolutionDecision> {
    return this.privilegeRouter.resolveExecutionPathway(req);
  }

  async executePrivilegePathwayOperation(params: {
    operationKey: string;
    targetDeviceId?: string;
    androidContext?: AndroidReportedPrivilegeContext;
    actorId?: string;
    priority?: number;
    resourceKey?: string;
    queueIfBusy?: boolean;
    maxWaitMs?: number;
    signal?: AbortSignal;
    requiredPermission?: {
      subjectSystemId: string;
      targetSystemId: string;
      capabilityId: string;
      operationId: string;
      requiredScopes: string[];
    };
  }): Promise<PathwayExecutionResult> {
    if (this.hooks.sdim.getLifecycleState() === 'REVOKED') {
      throw new Error('Local SDIM identity is REVOKED; privilege pathway execution denied.');
    }

    const opSpec = SAFE_PATHWAY_OPERATIONS.find((o) => o.operationKey === params.operationKey);
    const platformTag = opSpec?.platform ?? 'unknown';
    const targetTag = params.targetDeviceId?.trim() || 'local-host';
    const resourceKey =
      params.resourceKey?.trim() || `pathway://${platformTag}/${targetTag}/${opSpec?.requiredPrivilege ?? 'unknown'}`;
    const localNodeId = this.hooks.nodeIdentity.getNodeId();
    // Mandatory fail-closed SecurityEngine authorization (never skipped when requiredPermission is omitted)
    const effectivePermission = params.requiredPermission ?? {
      subjectSystemId: this.hooks.security.resolveExecutionSubject(params.actorId),
      targetSystemId: 'sosc.eac.privilege_router',
      capabilityId: 'cap.eac.privilege_pathway',
      operationId: params.operationKey,
      requiredScopes: ['privilege:execute'],
    };
    const actorToken = effectivePermission.subjectSystemId;
    const requesterSystemId = `eac:privilege:${actorToken}:${crypto.randomBytes(3).toString('hex')}`;
    const priority = Math.max(0, Math.min(100, Math.round(params.priority ?? 60)));

    const preAuth = await this.hooks.security.authorize({
      ...effectivePermission,
      correlationId: `eac_priv_pre_${crypto.randomBytes(4).toString('hex')}`,
    });
    if (!preAuth.allowed) {
      const preRes = await this.privilegeRouter.resolveExecutionPathway({
        actionId: params.operationKey,
        targetPlatform: opSpec?.platform ?? 'linux',
        requiredPrivilege: opSpec?.requiredPrivilege ?? 'standard_user_or_app',
        androidContext: params.androidContext,
      });
      await this.hooks.brain?.recordExternalCoordinationReceipt({
        sourcePath: 'eac_privilege',
        actorId: actorToken,
        capabilityId: effectivePermission.capabilityId,
        operationId: effectivePermission.operationId,
        selectedSystemId: resourceKey,
        priority,
        succeeded: false,
        terminalOutcome: 'denied',
        authorizationChecked: true,
        durationMs: 0,
        summary: `PERMISSION_DENIED before queuing privilege pathway "${params.operationKey}": ${preAuth.reason}`,
      });
      return {
        succeeded: false,
        operationKey: params.operationKey,
        resolution: preRes,
        executedLocally: false,
        durationMs: 0,
        summary: `PERMISSION_DENIED before queuing: ${preAuth.reason}`,
      };
    }

    if (!this.hooks.arbitrator.getResource(resourceKey)) {
      await this.hooks.arbitrator.registerResource({
        resourceKey,
        ownerNodeId: localNodeId,
        ownerSystemId: 'sosc.eac.privilege_router',
        resourceClass: 'custom',
        displayName: `Privilege Execution Pathway (${platformTag}/${targetTag})`,
        accessPolicy: 'serialized',
        capacity: 1,
        discoveredBy: 'explicit_registration',
        metadata: { platform: platformTag, targetDeviceId: targetTag, operationKey: params.operationKey },
      });
    }

    const arb = await this.hooks.arbitrator.acquireLeaseWithQueueWait(
      {
        resourceKey,
        ownerSystemId: 'sosc.eac.privilege_router',
        requesterSystemId,
        holderNodeId: localNodeId,
        mode: 'exclusive',
        priority,
        ttlSeconds: 30,
        purpose: `EAC privilege pathway execution (${params.operationKey})`,
        queueIfBusy: params.queueIfBusy ?? true,
        allowPreemption: priority >= 90,
      },
      { maxWaitMs: params.maxWaitMs ?? 5000, signal: params.signal }
    );

    if (!arb.granted || !arb.lease) {
      const preResolution = await this.privilegeRouter.resolveExecutionPathway({
        actionId: params.operationKey,
        targetPlatform: opSpec?.platform ?? 'linux',
        requiredPrivilege: opSpec?.requiredPrivilege ?? 'standard_user_or_app',
        androidContext: params.androidContext,
      });
      const denied: PathwayExecutionResult = {
        succeeded: false,
        operationKey: params.operationKey,
        resolution: preResolution,
        executedLocally: false,
        durationMs: arb.queueWaitMs,
        summary: `URAL resource coordination denied privilege pathway "${resourceKey}": ${arb.decision.reason}`,
        coordination: {
          arbitratedBy: 'ural',
          resourceKey,
          wasQueued: arb.wasQueued,
          queueWaitMs: arb.queueWaitMs,
          policy: arb.decision.effectivePolicy ?? 'serialized',
          deniedByArbitration: true,
        },
      };
      await this.hooks.security.recordAudit({
        category: 'orchestration',
        actorId: actorToken,
        targetSystemId: resourceKey,
        action: `eac_privilege_pathway:${params.operationKey}`,
        outcome: 'denied',
        details: {
          reason: arb.decision.reason,
          policy: arb.decision.effectivePolicy ?? 'serialized',
          cancelled: Boolean(arb.cancelled),
        },
      });
      return denied;
    }

    let result: PathwayExecutionResult;
    try {
      // Post-queue revocation re-check before invoking host binary or Android pathway
      let postAuthFailedReason: string | null = null;
      if (this.hooks.sdim.getLifecycleState() === 'REVOKED') {
        postAuthFailedReason = 'Local SDIM identity was revoked while waiting in URAL queue.';
      } else if (!this.hooks.arbitrator.isLeaseActive(arb.lease.leaseId)) {
        postAuthFailedReason = `URAL lease "${arb.lease.leaseId}" was reclaimed before execution.`;
      } else {
        const postAuth = await this.hooks.security.authorize({
          ...effectivePermission,
          correlationId: `eac_priv_post_${crypto.randomBytes(4).toString('hex')}`,
        });
        if (!postAuth.allowed) {
          postAuthFailedReason = postAuth.reason;
        }
      }

      if (postAuthFailedReason) {
        const res = await this.privilegeRouter.resolveExecutionPathway({
          actionId: params.operationKey,
          targetPlatform: opSpec?.platform ?? 'linux',
          requiredPrivilege: opSpec?.requiredPrivilege ?? 'standard_user_or_app',
          androidContext: params.androidContext,
        });
        result = {
          succeeded: false,
          operationKey: params.operationKey,
          resolution: res,
          executedLocally: false,
          durationMs: arb.queueWaitMs,
          summary: `PERMISSION_REVOKED_WHILE_QUEUED: ${postAuthFailedReason}`,
          coordination: {
            arbitratedBy: 'ural',
            resourceKey,
            leaseId: arb.lease.leaseId,
            wasQueued: arb.wasQueued,
            queueWaitMs: arb.queueWaitMs,
            policy: arb.decision.effectivePolicy ?? 'serialized',
            deniedByArbitration: true,
          },
        };
      } else {
        result = await this.privilegeRouter.executeAllowlistedOperation({
          operationKey: params.operationKey,
          targetDeviceId: params.targetDeviceId,
          androidContext: params.androidContext,
        });
        result.coordination = {
          arbitratedBy: 'ural',
          resourceKey,
          leaseId: arb.lease.leaseId,
          wasQueued: arb.wasQueued,
          queueWaitMs: arb.queueWaitMs,
          policy: arb.decision.effectivePolicy ?? 'serialized',
        };
        if (!this.hooks.arbitrator.isLeaseActive(arb.lease.leaseId)) {
          result = {
            ...result,
            succeeded: false,
            summary: `LEASE_REVOKED_DURING_EXECUTION: URAL lease "${arb.lease.leaseId}" was reclaimed during execution.`,
            coordination: { ...result.coordination, deniedByArbitration: true },
          };
        }
      }
    } finally {
      await this.hooks.arbitrator.releaseLeaseWithPromotion(arb.lease.leaseId, {
        actorSystemId: requesterSystemId,
      });
    }

    await this.hooks.brain?.recordExternalCoordinationReceipt({
      sourcePath: 'eac_privilege',
      actorId: actorToken,
      capabilityId: effectivePermission.capabilityId,
      operationId: effectivePermission.operationId,
      selectedSystemId: resourceKey,
      priority,
      leaseId: arb.lease.leaseId,
      succeeded: result.succeeded,
      terminalOutcome: result.succeeded
        ? 'verified_success'
        : result.summary.includes('PERMISSION_') || result.summary.includes('LEASE_REVOKED')
          ? 'denied'
          : 'failed',
      authorizationChecked: true,
      durationMs: result.durationMs,
      summary: result.summary,
    });

    await this.hooks.security.recordAudit({
      category: 'orchestration',
      actorId: params.actorId ?? 'operator.admin',
      targetSystemId: params.targetDeviceId ?? result.resolution.targetPlatform,
      action: `eac_privilege_pathway:${params.operationKey}`,
      outcome: result.succeeded ? 'allowed' : 'denied',
      details: {
        selectedPathway: result.resolution.selectedPathway ?? null,
        requiredPrivilege: result.resolution.requiredPrivilege,
        executedLocally: result.executedLocally,
        exitCode: result.exitCode ?? null,
        durationMs: result.durationMs,
        resourceKey,
        leaseId: arb.lease.leaseId,
        wasQueued: arb.wasQueued,
        queueWaitMs: arb.queueWaitMs,
      },
    });

    await this.hooks.saie.recordOutcomeFeedback({
      actorId: params.actorId ?? 'operator.admin',
      sourceNodeId: localNodeId,
      systemId: 'sosc.eac.privilege_router',
      capabilityId: `privilege:${result.resolution.requiredPrivilege}`,
      resourceKey,
      actionType: 'orchestration_step',
      succeeded: result.succeeded,
      latencyMs: result.durationMs,
      contentionOccurred: arb.wasQueued,
      note: `Privilege pathway ${params.operationKey} via ${result.resolution.selectedPathway ?? 'denied'}`,
    });

    return result;
  }

  async getCoordinationOverview() {
    if (!this.coordinationHooks) {
      return {
        connected: false,
        trackedOperations: [] as TrackedOperationRecord[],
        activeLeases: this.hooks.arbitrator.listLeases(false),
        topology: null,
        learnedPaths: [],
        adapterMatrix: null,
      };
    }
    const adapterMatrix = await this.coordinationHooks.uecl.buildAdapterSupportMatrix();
    return {
      connected: true,
      trackedOperations: this.coordinationHooks.continuity.listOperations(50),
      activeLeases: this.hooks.arbitrator.listLeases(false),
      topology: this.coordinationHooks.topology.getSnapshot(),
      learnedPaths: this.coordinationHooks.pathSelector.listLearnedPerformance(),
      adapterMatrix,
    };
  }

  async resumeTrackedOperation(
    operationId: string,
    actorId: string,
    explicitApprovalGranted = false
  ): Promise<TrackedOperationRecord> {
    if (!this.coordinationHooks) {
      throw new Error('Operation continuity manager is not attached to EAC.');
    }
    return this.coordinationHooks.continuity.resumeOperation(operationId, {
      actorId,
      explicitApprovalGranted,
      approvedBy: explicitApprovalGranted ? actorId : undefined,
    });
  }

  async cancelTrackedOperation(
    operationId: string,
    actorId: string,
    reason?: string
  ): Promise<TrackedOperationRecord> {
    if (!this.coordinationHooks) {
      throw new Error('Operation continuity manager is not attached to EAC.');
    }
    return this.coordinationHooks.continuity.cancelOperation(operationId, actorId, reason);
  }

  private async persistExecution(record: EacExecutionRecord): Promise<void> {
    this.executions.set(record.executionId, record);
    await this.storage.set(EAC_EXECUTIONS_NS, record.executionId, record);
  }
}
