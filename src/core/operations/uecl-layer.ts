import crypto from 'node:crypto';
import os from 'node:os';
import type { CentralApplicationBrain } from '../brain/central-brain.js';
import { DACP_SCOPE, type DacpNodeEngine } from '../dacp/protocol.js';
import type { UniversalDeviceCapabilityRegistry } from '../discovery/udcr.js';
import type { ExecutionPathwayId, PrivilegeExecutionRouter } from '../eac/privilege-router.js';
import type { CapabilityRegistry } from '../registry/registry.js';
import type { AdaptiveIntelligenceEngine } from '../saie/engine.js';
import type { SdimSecurityKernel } from '../sdim/engine.js';
import type { SecurityEngine } from '../security/engine.js';
import type { ResourceArbitrator } from '../udca/arbitrator.js';
import type { UniversalNodeIdentityManager } from '../udca/identity.js';
import type { UniversalProtocolFabric } from '../upf/fabric.js';
import type { IndustrialProtocolId } from '../upf/industrial-protocols.js';
import type { WindowsHostAgentManager } from '../windows/windows-host-agent.js';
import type { UdideAdvisoryPort } from '../udide/advisory-port.js';
import { UniversalOperationCatalogue } from './catalogue.js';
import {
  AdapterVerificationStatus,
  CompatibilityProfileManager,
  inspectHostCpuFeatures,
  mapNodeArchToSupported,
  NativeBridgeRegistry,
  probeRuntimeCompatibilityEngines,
  TranslationBlockCache,
} from './runtime-compat.js';
import { TranslationBackendRegistry } from './translation-backends.js';
import {
  HardwareProvenanceLevel,
  ProgressiveIntegrationTier,
  SupportedCpuArch,
  SupportedPlatformOs,
  TargetEnvironmentProfile,
  UECL_SPEC_VERSION,
  UeclExecutionOptions,
  UeclExecutionResult,
  UeclVerificationOutcome,
  UoicCompiledIR,
} from './types.js';
import { ORCHESTRATOR_SYSTEM_ID } from '../orchestration/types.js';
import { getPrivilegeRank, UniversalOperationCompiler, UoicMultiStepPlan } from './uoic-compiler.js';

class UeclControlError extends Error {
  constructor(
    public readonly code: 'EXECUTION_TIMEOUT' | 'EXECUTION_CANCELLED',
    message: string
  ) {
    super(message);
    this.name = 'UeclControlError';
  }
}

async function runWithTimeoutAndAbort<T>(
  fn: () => Promise<T>,
  timeoutMs: number,
  signal?: AbortSignal
): Promise<T> {
  if (signal?.aborted) {
    throw new UeclControlError(
      'EXECUTION_CANCELLED',
      `Execution cancelled before dispatch: ${String(signal.reason ?? 'abort signal active')}.`
    );
  }
  const effectiveTimeoutMs = Math.max(1, Math.floor(timeoutMs));
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const cleanup = () => {
      clearTimeout(timer);
      if (signal && onAbort) {
        signal.removeEventListener('abort', onAbort);
      }
    };
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(
        new UeclControlError(
          'EXECUTION_TIMEOUT',
          `UECL execution exceeded timeout ceiling of ${effectiveTimeoutMs}ms.`
        )
      );
    }, effectiveTimeoutMs);

    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(
        new UeclControlError(
          'EXECUTION_CANCELLED',
          `UECL execution cancelled via AbortSignal: ${String(signal?.reason ?? 'aborted')}.`
        )
      );
    };

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    Promise.resolve()
      .then(fn)
      .then(
        (res) => {
          if (settled) return;
          settled = true;
          cleanup();
          resolve(res);
        },
        (err) => {
          if (settled) return;
          settled = true;
          cleanup();
          reject(err);
        }
      );
  });
}

function detectHostOs(): SupportedPlatformOs {
  if (process.platform === 'linux') return 'linux';
  if (process.platform === 'win32') return 'windows';
  if (process.platform === 'darwin') return 'macos';
  return 'cross_platform';
}

function detectHostArch(): SupportedCpuArch {
  return mapNodeArchToSupported(process.arch);
}

function computeDigest(value: unknown): string {
  const canonical = JSON.stringify(value ?? {});
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function getNestedField(obj: Record<string, unknown>, path: string): unknown {
  if (path in obj) return obj[path];
  const parts = path.split('.');
  let current: unknown = obj;
  for (const part of parts) {
    if (!current || typeof current !== 'object' || !(part in (current as Record<string, unknown>))) {
      return undefined;
    }
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

/**
 * UECL — Universal Execution & Compatibility Layer.
 *
 * Consolidates environment profiling, progressive integration tiers (1..5),
 * safe instruction dispatch strictly through existing SoSC subsystems
 * (CAB, URAL, UPF, PrivilegeExecutionRouter, SDIM, SecurityEngine, WindowsHostAgent),
 * non-escalating compatibility fallback, and strict output verification.
 *
 * Architectural invariants:
 * - Never acts as a competing second execution engine; delegates through CAB/URAL/PrivilegeRouter/UPF.
 * - Never escalates privilege tier during fallback.
 * - Never fabricates hardware verification when running on host or simulated evidence.
 */
export interface UeclExecutionOutcomeEvent {
  executionId: string;
  irId: string;
  operationKey: string;
  genericCapabilityId: string;
  executedMethod: UeclExecutionResult['executedMethod'];
  implementationId?: string;
  targetSystemId?: string;
  targetDeviceId?: string;
  targetNodeId: string;
  succeeded: boolean;
  status: UeclExecutionResult['status'];
  durationMs: number;
  errorCode?: string;
  errorMessage?: string;
  summary: string;
  delegatedToCab: boolean;
}

export class UniversalExecutionCompatibilityLayer {
  readonly specVersion = UECL_SPEC_VERSION;
  readonly backends: TranslationBackendRegistry;
  readonly cache: TranslationBlockCache;
  readonly nativeBridges: NativeBridgeRegistry;
  readonly profiles: CompatibilityProfileManager;
  private udide?: UdideAdvisoryPort;
  private executionOutcomeListener?: (evt: UeclExecutionOutcomeEvent) => Promise<void> | void;

  constructor(
    private readonly deps: {
      catalogue: UniversalOperationCatalogue;
      uoic: UniversalOperationCompiler;
      brain: CentralApplicationBrain;
      arbitrator: ResourceArbitrator;
      registry: CapabilityRegistry;
      udcr: UniversalDeviceCapabilityRegistry;
      upf: UniversalProtocolFabric;
      privilegeRouter: PrivilegeExecutionRouter;
      sdim: SdimSecurityKernel;
      security: SecurityEngine;
      saie: AdaptiveIntelligenceEngine;
      nodeIdentity: UniversalNodeIdentityManager;
      dacp?: DacpNodeEngine;
      windowsAgent?: WindowsHostAgentManager;
      backends?: TranslationBackendRegistry;
      cache?: TranslationBlockCache;
      nativeBridges?: NativeBridgeRegistry;
      profiles?: CompatibilityProfileManager;
    }
  ) {
    this.backends = deps.backends ?? new TranslationBackendRegistry();
    this.cache = deps.cache ?? new TranslationBlockCache();
    this.nativeBridges = deps.nativeBridges ?? new NativeBridgeRegistry();
    this.profiles = deps.profiles ?? new CompatibilityProfileManager();
  }

  setUdide(udide: UdideAdvisoryPort): void {
    this.udide = udide;
  }

  setExecutionOutcomeListener(
    listener: (evt: UeclExecutionOutcomeEvent) => Promise<void> | void
  ): void {
    this.executionOutcomeListener = listener;
  }

  /**
   * Builds a live, evidence-backed compatibility and progressive integration profile
   * for the local host, a registered system, or a UDCR-discovered device.
   */
  async inspectTargetEnvironment(params: {
    deviceId?: string;
    systemId?: string;
  } = {}): Promise<TargetEnvironmentProfile> {
    const inspectedAt = new Date().toISOString();
    const hostOs = detectHostOs();
    const hostArch = detectHostArch();

    const udcrDevice = params.deviceId ? this.deps.udcr.getDevice(params.deviceId) : undefined;
    const registeredSys = params.systemId ? this.deps.registry.getSystem(params.systemId) : undefined;

    const androidCtx = udcrDevice
      ? this.deps.privilegeRouter.deriveAndroidContextFromUdcr(udcrDevice)
      : undefined;
    const envProbes = await this.deps.privilegeRouter.inspectAvailableEnvironments(androidCtx);

    const verifiedPathways: ExecutionPathwayId[] = envProbes
      .filter((p) => p.available && p.verifiedLive)
      .map((p) => p.pathwayId);
    const unavailablePathways: ExecutionPathwayId[] = envProbes
      .filter((p) => !(p.available && p.verifiedLive))
      .map((p) => p.pathwayId);

    const upfAdapters = this.deps.upf.listAdapters().map((a) => a.protocolId);
    const connectedSystems = this.deps.registry.listSystems().filter((s) => s.connected && !s.expired);
    const windowsAgents = this.deps.windowsAgent?.listAgents() ?? [];
    const verifiedWindowsAgent = windowsAgents.find(
      (a) => a.driverSignatureEnforcementEnabled && a.elevatedAdminVerified
    );

    const netIfaces = Object.keys(os.networkInterfaces());
    const communicationInterfaces = udcrDevice
      ? [...udcrDevice.availableInterfaces]
      : Array.from(
          new Set([
            ...netIfaces.map((n) => `net:${n}`),
            'sosc_communication_bus',
            'upf_protocol_fabric',
          ])
        );

    const availableApisAndSdks = [
      'SoSC USIC Capability Registry',
      'SoSC Communication Bus (CAB)',
      'SoSC URAL Resource Arbitrator',
      'SoSC SDIM Ed25519 Security Kernel',
      `SoSC UPF Protocol Fabric (${upfAdapters.length} adapters)`,
      `Node.js Native Runtime (${process.version})`,
    ];
    if (connectedSystems.length > 0) {
      availableApisAndSdks.push(`Connected USIC Connectors (${connectedSystems.length})`);
    }
    if (windowsAgents.length > 0) {
      availableApisAndSdks.push(`Windows Host Agent Telemetry (${windowsAgents.length} reported)`);
    }

    const hardwareCapabilities: string[] = udcrDevice
      ? [...udcrDevice.availableCapabilities]
      : [
          `cpu_cores:${os.cpus().length}`,
          `total_memory_mb:${Math.round(os.totalmem() / (1024 * 1024))}`,
          `network_interfaces:${netIfaces.length}`,
          `sdim_hardware_backed:${this.deps.sdim.getAttestation().hardwareBacked}`,
        ];

    const manufacturerRestrictions: string[] = [
      'Non-transitive privilege boundaries enforced: Android Device Owner DPM, ADB, Shizuku, Root, and Knox remain strictly separated.',
      'Tier 5 firmware modification is fail-closed without verified OEM signing and authorised physical hardware lock.',
    ];
    if (hostOs !== 'windows' && windowsAgents.length === 0) {
      manufacturerRestrictions.push(
        'Microsoft Windows WHQL/WDF driver operations unavailable on non-Windows host without verified Windows Host Agent.'
      );
    }
    if (udcrDevice?.oemFamily) {
      manufacturerRestrictions.push(
        `Target OEM family "${udcrDevice.oemFamily}" highest verified stage: ${udcrDevice.highestVerifiedStage}.`
      );
    }

    const hasTier2 = verifiedPathways.some((p) =>
      [
        'linux_root_uid0',
        'linux_sudo_elevated',
        'android_device_owner',
        'android_system_app',
        'android_root_superuser',
      ].includes(p)
    );
    const hasTier3 = verifiedPathways.some((p) =>
      ['android_adb_shell', 'android_native_service', 'android_knox_enterprise'].includes(p)
    );
    const hasTier4 =
      Boolean(verifiedWindowsAgent) ||
      Boolean(udcrDevice && udcrDevice.highestVerifiedStage === 'operational');

    const progressiveIntegrationTiers: TargetEnvironmentProfile['progressiveIntegrationTiers'] = [
      {
        tier: 1,
        name: 'Application-Level APIs',
        available: true,
        provenanceLevel: connectedSystems.length > 0 ? 'physically_available' : 'discovered',
        evidence: `USIC bus, local Node.js runtime, and ${connectedSystems.length} connected connector(s) active.`,
      },
      {
        tier: 2,
        name: 'Privileged Native Interfaces',
        available: hasTier2,
        provenanceLevel: hasTier2 ? 'physically_available' : 'declared',
        evidence: hasTier2
          ? `Verified native privilege pathway(s): ${verifiedPathways.join(', ')}.`
          : 'No verified root/sudo/DPM/privileged native pathway active on this runtime.',
      },
      {
        tier: 3,
        name: 'OS Services & Authorised Developer Interfaces',
        available: hasTier3,
        provenanceLevel: hasTier3 ? 'physically_available' : 'declared',
        evidence: hasTier3
          ? `Verified OS/developer interface(s): ${verifiedPathways.join(', ')}.`
          : 'No verified ADB/native-service/Knox developer pathway active on this runtime.',
      },
      {
        tier: 4,
        name: 'Drivers & Hardware Abstraction Layers (HAL)',
        available: hasTier4,
        provenanceLevel: hasTier4 ? 'hardware_verified' : 'declared',
        evidence: hasTier4
          ? verifiedWindowsAgent
            ? `Verified WHQL/DSE Windows Host Agent "${verifiedWindowsAgent.agentId}" active.`
            : `UDCR device "${udcrDevice?.deviceId}" reached operational verification.`
          : 'No verified kernel driver/HAL or WHQL Windows Host Agent attached; fail-closed.',
      },
      {
        tier: 5,
        name: 'Authorised Firmware & User-Owned Hardware Interfaces',
        available: false,
        provenanceLevel: 'declared',
        evidence:
          'Reference-only on host runtime: requires physical hardware presence, verified OEM signing, and explicit user-owned firmware write unlock.',
      },
    ];

    const osPlatform: SupportedPlatformOs = udcrDevice
      ? udcrDevice.oemFamily === 'samsung' ||
        udcrDevice.oemFamily === 'google' ||
        udcrDevice.oemFamily === 'zebra' ||
        udcrDevice.oemFamily === 'honeywell'
        ? 'android'
        : udcrDevice.manufacturer.toLowerCase().includes('microsoft')
          ? 'windows'
          : 'embedded'
      : hostOs;

    const provenanceLevel: HardwareProvenanceLevel = udcrDevice
      ? udcrDevice.highestVerifiedStage === 'operational'
        ? 'hardware_verified'
        : udcrDevice.highestVerifiedStage === 'connected' || udcrDevice.highestVerifiedStage === 'permitted'
          ? 'physically_available'
          : 'discovered'
      : 'physically_available';

    const hostCpuFeatures = inspectHostCpuFeatures();
    if (!udcrDevice && hostCpuFeatures.detectedIsaExtensions.length > 0) {
      hardwareCapabilities.push(
        `isa_vector_bits:${hostCpuFeatures.vectorWidthBits}`,
        `hw_crypto_accel:${hostCpuFeatures.hasHardwareCryptoAccel}`
      );
    }

    let persistedKnowledgeSummary: TargetEnvironmentProfile['persistedKnowledgeSummary'];
    if (this.udide) {
      const consult = this.udide.consultKnowledgeForDevice({
        deviceRef: udcrDevice?.deviceId ?? registeredSys?.systemId ?? this.deps.nodeIdentity.getNodeId(),
        manufacturer: udcrDevice?.manufacturer,
        model: udcrDevice?.model,
        usbVendorId: udcrDevice?.hardwareIdentifiers.usbVendorIdHex,
      });
      const recommendedMethods: string[] = [];
      if (consult.recommendedConnectionMethod) {
        recommendedMethods.push(
          `${consult.recommendedConnectionMethod.method}(${consult.recommendedConnectionMethod.transport})`
        );
      }
      for (const s of consult.priorOperations.reusableSuccesses.slice(0, 5)) {
        if (!recommendedMethods.includes(s.executionPath)) {
          recommendedMethods.push(s.executionPath);
        }
      }
      persistedKnowledgeSummary = {
        consulted: true,
        matchedEntityId: consult.matchedEntity?.entityId,
        matchedEntityName: consult.matchedEntity?.name,
        evidenceState: consult.matchedEntity?.evidenceState,
        priorSuccessfulConnectionCount: consult.priorConnections.filter((c) => c.establishmentResult === 'succeeded').length,
        priorSuccessfulOperationCount: consult.priorOperations.succeededCount,
        priorFailureCount: consult.priorOperations.failedCount,
        revisionDriftDetected: consult.revisionDriftDetected,
        recommendedMethods,
        grantsAuthority: false,
      };
    }

    return {
      inspectedAt,
      targetId: udcrDevice?.deviceId ?? registeredSys?.systemId ?? this.deps.nodeIdentity.getNodeId(),
      displayName:
        udcrDevice?.displayName ??
        registeredSys?.contract.name ??
        `${os.hostname()} (${process.platform}/${process.arch})`,
      cpuArch: hostArch,
      osPlatform,
      osVersion: udcrDevice ? `${udcrDevice.manufacturer} ${udcrDevice.model}` : `${os.type()} ${os.release()}`,
      nativeExecutionEnvironment: `Node.js ${process.version} (${process.platform}/${process.arch})`,
      availableApisAndSdks,
      communicationInterfaces,
      hardwareCapabilities,
      supportedProtocols: upfAdapters,
      manufacturerRestrictions,
      verifiedPrivilegePathways: verifiedPathways,
      unavailablePrivilegePathways: unavailablePathways,
      progressiveIntegrationTiers,
      provenanceLevel,
      hostCpuFeatures,
      persistedKnowledgeSummary,
    };
  }

  /**
   * Executes a previously compiled UOIC-IR v1.0 strictly through existing SoSC
   * authorization, URAL arbitration, and execution pathways.
   */
  async executeCompiledIR(
    ir: UoicCompiledIR,
    options: UeclExecutionOptions
  ): Promise<UeclExecutionResult> {
    const executionId = `uecl_${crypto.randomBytes(6).toString('hex')}`;
    const startedMs = Date.now();
    const startedAt = new Date(startedMs).toISOString();
    const localNodeId = this.deps.nodeIdentity.getNodeId();

    const makeFailResult = (
      status: UeclExecutionResult['status'],
      code: string,
      message: string,
      extras: Partial<UeclExecutionResult> = {}
    ): UeclExecutionResult => {
      const completedAt = new Date().toISOString();
      return {
        executionId,
        irId: ir.irId,
        operationKey: ir.genericOperation.operationKey,
        succeeded: false,
        status,
        startedAt,
        completedAt,
        durationMs: Math.max(1, Date.now() - startedMs),
        executedMethod: ir.executionPathway.method,
        executedImplementationId: ir.selectedImplementation?.implementationId,
        fallbackUsed: false,
        targetSystemId: ir.selectedTarget.systemId,
        targetDeviceId: ir.selectedTarget.deviceId,
        targetNodeId: ir.selectedTarget.nodeId || localNodeId,
        uralArbitrated: false,
        verification: {
          verified: false,
          checkedFields: [],
          missingFields: ir.verificationRequirements.requiredOutputFields,
          outputDigestSha256: computeDigest({ error: code }),
          provenanceLevel: ir.selectedTarget.provenanceLevel,
          summary: message,
        },
        error: { code, message },
        summary: message,
        ...extras,
      };
    };

    // 1. Independent IR validation gate (strict separation of compile vs execute)
    const irValidation = this.deps.uoic.validateIR(ir);
    if (!irValidation.valid) {
      await this.deps.security.recordAudit({
        category: 'orchestration',
        actorId: options.actorId,
        action: 'uecl_ir_validation_rejected',
        targetSystemId: ir.selectedTarget.systemId,
        outcome: 'denied',
        details: { irId: ir.irId, errors: irValidation.errors },
      });
      return makeFailResult(
        'denied',
        'INVALID_UOIC_IR',
        `UOIC-IR validation failed: ${irValidation.errors.join(' | ')}`
      );
    }

    // 2. Live SDIM & DACP revocation gate (never trust stale compile-time status!)
    const sdimState = this.deps.sdim.getLifecycleState();
    if (sdimState === 'REVOKED' || sdimState === 'SUSPENDED') {
      return makeFailResult(
        'revoked',
        'SDIM_REVOKED',
        `Execution blocked: local SDIM identity is "${sdimState}".`
      );
    }
    const allScopesMask =
      DACP_SCOPE.SENSING |
      DACP_SCOPE.ACTUATION |
      DACP_SCOPE.COMMUNICATION |
      DACP_SCOPE.ADMINISTRATIVE;
    const dacpSnap = this.deps.dacp?.getOverviewSnapshot();
    if (
      this.deps.dacp &&
      (dacpSnap?.authorityUncertain ||
        this.deps.dacp.isScopeRevoked(options.actorId, allScopesMask) ||
        (ir.selectedTarget.deviceId &&
          this.deps.dacp.isScopeRevoked(ir.selectedTarget.deviceId, allScopesMask)))
    ) {
      await this.deps.security.recordAudit({
        category: 'permission_revocation',
        actorId: options.actorId,
        action: 'uecl_execution_revoked_gate',
        targetSystemId: ir.selectedTarget.systemId ?? ir.selectedTarget.deviceId,
        outcome: 'denied',
        details: { irId: ir.irId, routineId: options.routineId },
      });
      return makeFailResult(
        'revoked',
        'DACP_AUTHORITY_REVOKED',
        dacpSnap?.authorityUncertain
          ? `Execution blocked: DACP authority uncertain (${dacpSnap.authorityUncertaintyReason ?? 'ledger conflict'}).`
          : `Execution blocked: actor "${options.actorId}" or target device is revoked in DACP ledger.`
      );
    }

    // 3. Cooperative cancellation check before touching leases or subsystems
    if (options.signal?.aborted) {
      return makeFailResult(
        'cancelled',
        'EXECUTION_CANCELLED',
        `Execution cancelled before dispatch: ${String(options.signal.reason ?? 'abort signal active')}.`
      );
    }

    // 4. Enforce compiled executability and explicit operator approval boundary
    if (!ir.executable || !ir.selectedImplementation || ir.instructions.length === 0) {
      return makeFailResult(
        'denied',
        'OPERATION_NOT_EXECUTABLE',
        ir.blockingReasons[0] ?? 'Compiled UOIC-IR is not executable on the current target environment.'
      );
    }

    if (ir.executionPathway.requiresExplicitApproval && !options.explicitApprovalGranted) {
      return makeFailResult(
        'awaiting_approval',
        'EXPLICIT_APPROVAL_REQUIRED',
        `Operation "${ir.genericOperation.operationKey}" requires explicit operator approval before execution.`
      );
    }

    const instruction = ir.instructions[0]!;
    const resourceKey = ir.executionPathway.resourceKey;

    // 4b. Live target device connectivity & physical target lock verification
    const boundDeviceId = instruction.targetDeviceId ?? ir.selectedTarget.deviceId;
    const liveUdcrDevice = boundDeviceId ? this.deps.udcr.getDevice(boundDeviceId) : undefined;
    if (boundDeviceId && (!liveUdcrDevice || !liveUdcrDevice.stageMatrix.connected.verified)) {
      return makeFailResult(
        'denied',
        'TARGET_DEVICE_DISCONNECTED',
        `Bound target device "${boundDeviceId}" is no longer connected/verified in UDCR.`
      );
    }

    if (ir.genericOperation.constraints.requiresPhysicalTargetLock) {
      const hasVerifiedPhysicalTarget = Boolean(
        liveUdcrDevice &&
          liveUdcrDevice.stageMatrix.connected.verified &&
          (liveUdcrDevice.highestVerifiedStage === 'connected' ||
            liveUdcrDevice.highestVerifiedStage === 'operational')
      );
      if (!hasVerifiedPhysicalTarget) {
        await this.deps.security.recordAudit({
          category: 'orchestration',
          actorId: options.actorId,
          action: 'uecl_physical_target_lock_denied',
          targetSystemId: boundDeviceId ?? ir.selectedTarget.systemId,
          outcome: 'denied',
          details: { irId: ir.irId, operationKey: ir.genericOperation.operationKey },
        });
        return makeFailResult(
          'denied',
          'PHYSICAL_TARGET_LOCK_REQUIRED',
          `Operation "${ir.genericOperation.operationKey}" requires a verified physical target lock on a connected/operational UDCR device.`
        );
      }
    }

    // 4c. Live SecurityEngine permission re-verification for USIC operations (never rely on stale compile-time grants)
    if (instruction.method === 'usic_bus_operation') {
      const targetSysId = instruction.targetSystemId ?? ir.selectedImplementation.targetMapping.preferredSystemId;
      const capId = ir.selectedImplementation.targetMapping.usicCapabilityId;
      const opId = ir.selectedImplementation.targetMapping.usicOperationId;
      if (targetSysId && capId) {
        const sys = this.deps.registry.getSystem(targetSysId);
        if (!sys || !sys.connected || sys.expired) {
          return makeFailResult(
            'denied',
            'TARGET_SYSTEM_UNAVAILABLE',
            `Target USIC system "${targetSysId}" is offline or unregistered.`
          );
        }
        const opDef = sys.contract.operations.find((o) => o.operationId === opId && o.capabilityId === capId);
        const reqScopes = Array.from(
          new Set([...ir.selectedImplementation.requiredPermissions, ...(opDef?.requiredPermissions ?? [])])
        );
        if (reqScopes.length > 0) {
          const authDecision = await this.deps.security.authorize({
            subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
            targetSystemId: targetSysId,
            capabilityId: capId,
            operationId: opId ?? ir.genericOperation.operationKey,
            requiredScopes: reqScopes,
            correlationId: ir.irId,
          });
          if (!authDecision.allowed) {
            await this.deps.security.recordAudit({
              category: 'permission_revocation',
              actorId: options.actorId,
              action: 'uecl_live_permission_denied',
              targetSystemId: targetSysId,
              outcome: 'denied',
              details: {
                irId: ir.irId,
                capId,
                missingScopes: authDecision.missingScopes,
                reason: authDecision.reason,
              },
            });
            return makeFailResult(
              'denied',
              'PERMISSION_DENIED',
              `Live SecurityEngine verification denied execution: ${authDecision.reason} [${authDecision.missingScopes.join(', ')}] on "${targetSysId}".`
            );
          }
        }
      }
    } else {
      // 4d. Live SecurityEngine verification for ALL non-USIC UECL execution branches
      const subjectSystemId = this.deps.security.resolveExecutionSubject(options.actorId);
      const nonUsicScopes = [
        ir.genericOperation.constraints.mutatesDeviceState ? 'execute' : 'inspect',
      ];
      const authDecision = await this.deps.security.authorize({
        subjectSystemId,
        targetSystemId: 'sosc.uecl.runtime',
        capabilityId: 'cap.uecl.non_usic',
        operationId: ir.genericOperation.operationKey,
        requiredScopes: nonUsicScopes,
        correlationId: ir.irId,
      });
      if (!authDecision.allowed) {
        await this.deps.security.recordAudit({
          category: 'permission_revocation',
          actorId: options.actorId,
          action: 'uecl_non_usic_permission_denied',
          targetSystemId: 'sosc.uecl.runtime',
          outcome: 'denied',
          details: {
            irId: ir.irId,
            method: instruction.method,
            operationKey: ir.genericOperation.operationKey,
            subjectSystemId,
            missingScopes: authDecision.missingScopes,
            reason: authDecision.reason,
          },
        });
        await this.deps.brain.recordExternalCoordinationReceipt({
          sourcePath: 'uecl_runtime',
          actorId: subjectSystemId,
          capabilityId: 'cap.uecl.non_usic',
          operationId: ir.genericOperation.operationKey,
          selectedSystemId: instruction.targetDeviceId ?? 'sosc.uecl.runtime',
          priority: ir.normalizedIntent.priority,
          succeeded: false,
          terminalOutcome: 'denied',
          authorizationChecked: true,
          durationMs: 0,
          summary: `UECL non-USIC branch "${instruction.method}" denied by SecurityEngine: ${authDecision.reason}`,
        });
        return makeFailResult(
          'denied',
          'PERMISSION_DENIED',
          `Live SecurityEngine verification denied non-USIC UECL execution: ${authDecision.reason} [${authDecision.missingScopes.join(', ')}].`
        );
      }
    }

    // 5. Execute through existing SoSC subsystems with mandatory URAL arbitration, real timeout & AbortSignal enforcement
    const effectiveTimeoutMs =
      options.timeoutMsOverride !== undefined
        ? Math.max(1, Math.min(options.timeoutMsOverride, instruction.timeoutMs))
        : instruction.timeoutMs;
    const requiresExclusiveLease = Boolean(
      ir.genericOperation.constraints.mutatesDeviceState ||
        ir.genericOperation.constraints.requiresPhysicalTargetLock
    );

    let acquiredLeaseId: string | undefined;
    let uralArbitrated = false;
    let rawOutput: Record<string, unknown> | undefined;
    let provenanceLevel: HardwareProvenanceLevel = ir.selectedTarget.provenanceLevel;
    let executionError: { code: string; message: string; isContention?: boolean; isCancelled?: boolean } | undefined;

    try {
      if (instruction.method === 'usic_bus_operation') {
        const capId = ir.selectedImplementation.targetMapping.usicCapabilityId;
        const opId = ir.selectedImplementation.targetMapping.usicOperationId;
        if (!capId || !opId) {
          executionError = {
            code: 'MISSING_USIC_MAPPING',
            message: 'Selected Layer B implementation lacks USIC capability/operation mapping.',
          };
        } else {
          // Translate Layer A generic parameters into native USIC connector input schema
          let translatedInput: Record<string, unknown> = { ...instruction.parameters };
          if (opId === 'op.sdk.normalize') {
            translatedInput = { text: String(instruction.parameters.text ?? '') };
          } else if (opId === 'op.host.telemetry.read') {
            translatedInput = {};
          } else if (opId === 'op.inbox.file.receive' && !instruction.parameters.contentBase64) {
            const rawContent = Buffer.from(String(instruction.parameters.content ?? ''), 'utf8');
            translatedInput = {
              fileName: String(instruction.parameters.fileName ?? instruction.parameters.filename ?? 'artifact.txt'),
              contentBase64: rawContent.toString('base64'),
              expectedSha256: crypto.createHash('sha256').update(rawContent).digest('hex'),
            };
          }

          // Delegate strictly to CentralApplicationBrain under bounded timeout & AbortSignal
          const cabRes = await runWithTimeoutAndAbort(
            () =>
              this.deps.brain.executeCoordinatedOperation({
                actorId: options.actorId,
                sourcePath: 'eac',
                capabilityId: capId,
                operationId: opId,
                input: translatedInput,
                preferredSystemId: instruction.targetSystemId,
                preferredNodeId: instruction.targetNodeId,
                resourceKey,
                priority: ir.normalizedIntent.priority,
                allowRemote: true,
                allowFailover: Boolean(options.allowCompatibilityFallback),
                requireVerified: false,
                correlationId: options.correlationId,
              }),
            effectiveTimeoutMs,
            options.signal
          );
          uralArbitrated = true;
          acquiredLeaseId = cabRes.leaseId;
          if (cabRes.succeeded) {
            rawOutput =
              cabRes.output && typeof cabRes.output === 'object'
                ? (cabRes.output as Record<string, unknown>)
                : { result: cabRes.output };
            provenanceLevel = 'physically_available';
          } else {
            const errCode = cabRes.error?.code ?? 'CAB_EXECUTION_FAILED';
            const errMsg = cabRes.error?.message ?? 'Central Brain coordinated execution failed.';
            const isContention =
              errCode.includes('CONTENTION') ||
              errCode.includes('LEASE') ||
              errCode.includes('FENCE') ||
              errMsg.toLowerCase().includes('lease') ||
              errMsg.toLowerCase().includes('contention');
            executionError = { code: errCode, message: errMsg, isContention };
          }
        }
      } else {
        // Non-USIC execution methods: acquire URAL lease directly unless caller passed existingLeaseId
        if (!options.existingLeaseId) {
          const leaseDecision = await this.deps.arbitrator.requestLease({
            resourceKey,
            ownerSystemId: instruction.targetSystemId ?? instruction.targetDeviceId ?? localNodeId,
            requesterSystemId: options.actorId,
            holderNodeId: localNodeId,
            mode: requiresExclusiveLease ? 'exclusive' : 'shared',
            priority: ir.normalizedIntent.priority,
            ttlSeconds: Math.max(15, Math.ceil(effectiveTimeoutMs / 1000) + 15),
            purpose: `UECL execution ${executionId} (${ir.genericOperation.operationKey})`,
            queueIfBusy: false,
          });
          uralArbitrated = true;
          if (!leaseDecision.granted || !leaseDecision.lease) {
            return makeFailResult(
              'blocked_resource_contention',
              'URAL_RESOURCE_CONTENTION',
              leaseDecision.reason || `URAL denied lease on resource "${resourceKey}" due to contention.`,
              { uralArbitrated: true }
            );
          }
          acquiredLeaseId = leaseDecision.lease.leaseId;
        } else {
          uralArbitrated = true;
        }

        // Dispatch to the exact native/protocol subsystem inside timeout + abort guard
        await runWithTimeoutAndAbort(
          async () => {
            if (instruction.method === 'local_host_inspector') {
          if (
            instruction.actionIdentifier === 'sdim_self_attestation' ||
            ir.genericOperation.operationKey === 'op.security.verify_sdim_identity'
          ) {
            const challenge = this.deps.sdim.issueChallenge({
              expectedResponderNodeId: localNodeId,
              ttlSeconds: 30,
            });
            const response = this.deps.sdim.respondToChallenge(challenge);
            const verifiedChallenge = this.deps.sdim.verifyChallengeResponse(
              response,
              this.deps.sdim.getActivePublicKeyPem()
            );
            const attestation = this.deps.sdim.getAttestation();
            rawOutput = {
              verified: verifiedChallenge.verified,
              nodeId: this.deps.sdim.getLogicalNodeId(),
              lifecycleState: this.deps.sdim.getLifecycleState(),
              challengeVerified: verifiedChallenge.verified,
              assuranceTier: attestation.assuranceTier,
              hardwareBacked: attestation.hardwareBacked,
              signatureAlgorithm: 'Ed25519',
              verifiedAt: new Date().toISOString(),
            };
            provenanceLevel = attestation.hardwareBacked ? 'hardware_verified' : 'physically_available';
          } else if (ir.genericOperation.operationKey === 'op.network.inspect_interfaces') {
            const ifaces = os.networkInterfaces();
            const entries = Object.entries(ifaces).map(([name, addrs]) => ({
              name,
              addresses: (addrs ?? []).map((a) => ({
                address: a.address,
                family: a.family,
                internal: a.internal,
              })),
            }));
            rawOutput = {
              interfaces: entries,
              links: entries.map((e) => e.name).join(', '),
              activeCount: entries.length,
              hostname: os.hostname(),
              inspectedAt: new Date().toISOString(),
            };
            provenanceLevel = 'physically_available';
          } else {
            const totalMem = os.totalmem();
            const freeMem = os.freemem();
            rawOutput = {
              hostname: os.hostname(),
              platform: process.platform,
              arch: process.arch,
              osRelease: os.release(),
              cpuCount: os.cpus().length,
              loadAverage: os.loadavg(),
              uptimeSeconds: Math.round(os.uptime()),
              totalMemoryMb: Math.round(totalMem / (1024 * 1024)),
              freeMemoryMb: Math.round(freeMem / (1024 * 1024)),
              memoryUtilizationPct: Math.round(((totalMem - freeMem) / Math.max(1, totalMem)) * 1000) / 10,
              inspectedAt: new Date().toISOString(),
            };
            provenanceLevel = 'physically_available';
          }
        } else if (instruction.method === 'upf_protocol_frame') {
          const protoId = (ir.selectedImplementation!.targetMapping.upfProtocolId ?? 'modbus_tcp') as IndustrialProtocolId;
          const frameOp = ir.selectedImplementation!.targetMapping.upfFrameOperation ?? instruction.actionIdentifier;
          const built = this.deps.upf.buildIndustrialCommand({
            protocolId: protoId,
            operation: frameOp,
            parameters: instruction.parameters,
          });
          rawOutput = {
            protocolId: built.protocolId,
            protocolFamily: built.protocolId,
            operation: built.operation,
            frameHex: built.frameHex,
            byteLength: built.byteLength,
            verifiedSelfDecode: built.verifiedSelfDecode,
            hostCompiledOnly: true,
            note: 'Binary industrial protocol frame compiled and self-decoded via UPF; live PLC wire exchange requires a reachable industrial endpoint.',
          };
          provenanceLevel = liveUdcrDevice
            ? liveUdcrDevice.highestVerifiedStage === 'operational'
              ? 'hardware_verified'
              : 'physically_available'
            : 'simulated';
        } else if (instruction.method === 'privilege_pathway_command') {
          const udcrDev = instruction.targetDeviceId
            ? this.deps.udcr.getDevice(instruction.targetDeviceId)
            : undefined;
          const androidCtx = udcrDev
            ? this.deps.privilegeRouter.deriveAndroidContextFromUdcr(udcrDev)
            : undefined;
          const privRes = await this.deps.privilegeRouter.executeAllowlistedOperation({
            operationKey: instruction.actionIdentifier,
            targetDeviceId: instruction.targetDeviceId,
            androidContext: androidCtx,
          });
          if (privRes.succeeded) {
            rawOutput = {
              pathwayUsed: privRes.resolution.selectedPathway ?? 'unknown',
              stdout: privRes.stdout,
              exitCode: privRes.exitCode,
              output: privRes.stdout,
              completedAt: new Date().toISOString(),
            };
            provenanceLevel = 'physically_available';
          } else {
            executionError = {
              code: 'PRIVILEGE_PATHWAY_FAILED',
              message: privRes.stderr ?? privRes.summary ?? 'Privilege pathway execution denied or failed.',
            };
          }
        } else if (instruction.method === 'windows_host_agent') {
          const agents = this.deps.windowsAgent?.listAgents() ?? [];
          const agent = agents.find((a) => a.driverSignatureEnforcementEnabled);
          if (!agent) {
            executionError = {
              code: 'WINDOWS_HOST_AGENT_UNAVAILABLE',
              message:
                'No verified Windows Host Agent with Driver Signature Enforcement (DSE) enabled is currently reporting.',
            };
          } else {
            rawOutput = {
              agentId: agent.agentId,
              hostname: agent.hostname,
              dseEnforced: agent.driverSignatureEnforcementEnabled,
              driverSignatureEnforcementEnabled: agent.driverSignatureEnforcementEnabled,
              elevatedAdminVerified: agent.elevatedAdminVerified,
              pnpDevicesCount: agent.pnpDevices.length,
              reportedAt: agent.reportedAt,
            };
            provenanceLevel = 'hardware_verified';
          }
        } else {
          executionError = {
            code: 'HARDWARE_BRIDGE_UNAVAILABLE',
            message: `Execution method "${instruction.method}" requires an active verified physical hardware bridge.`,
          };
        }
          },
          effectiveTimeoutMs,
          options.signal
        );
      }
    } catch (err) {
      if (err instanceof UeclControlError) {
        executionError = {
          code: err.code,
          message: err.message,
          isCancelled: err.code === 'EXECUTION_CANCELLED',
        };
      } else {
        executionError = {
          code: 'UECL_DISPATCH_EXCEPTION',
          message: (err as Error).message,
        };
      }
    } finally {
      // Always release lease acquired directly by UECL (even on failure, timeout, or cancellation)
      if (acquiredLeaseId && instruction.method !== 'usic_bus_operation') {
        try {
          await this.deps.arbitrator.releaseLeaseWithPromotion(acquiredLeaseId, {
            actorSystemId: options.actorId,
          });
        } catch {
          // Best-effort cleanup if already reclaimed by revocation/disconnect interrupt
        }
      }
    }

    if (instruction.method !== 'usic_bus_operation') {
      await this.deps.brain.recordExternalCoordinationReceipt({
        sourcePath: 'uecl_runtime',
        actorId: this.deps.security.resolveExecutionSubject(options.actorId),
        capabilityId: 'cap.uecl.non_usic',
        operationId: ir.genericOperation.operationKey,
        selectedSystemId: instruction.targetDeviceId ?? 'sosc.uecl.runtime',
        priority: ir.normalizedIntent.priority,
        leaseId: acquiredLeaseId,
        succeeded: !executionError,
        terminalOutcome: !executionError
          ? 'verified_success'
          : executionError.code === 'PERMISSION_DENIED' || executionError.code === 'URAL_RESOURCE_CONTENTION'
            ? 'denied'
            : 'failed',
        authorizationChecked: true,
        durationMs: Math.max(0, Date.now() - startedMs),
        summary: executionError
          ? `UECL non-USIC execution (${instruction.method}) failed: ${executionError.code} — ${executionError.message}`
          : `UECL non-USIC execution (${instruction.method}) completed for ${ir.genericOperation.operationKey}.`,
      });
    }

    // 6. Strict non-escalating compatibility fallback:
    //    - Never allowed on contention, revocation, auth denial, timeout, cancellation, or target lock failure.
    //    - Never elevates integrationTier or privilege rank.
    //    - Never silently switches targetDeviceId or bypasses authorization.
    const NON_FALLBACK_CODES = new Set([
      'URAL_RESOURCE_CONTENTION',
      'PERMISSION_DENIED',
      'SDIM_REVOKED',
      'DACP_AUTHORITY_REVOKED',
      'EXPLICIT_APPROVAL_REQUIRED',
      'PHYSICAL_TARGET_LOCK_REQUIRED',
      'EXECUTION_TIMEOUT',
      'EXECUTION_CANCELLED',
      'TARGET_DEVICE_DISCONNECTED',
      'INVALID_UOIC_IR',
    ]);
    if (
      executionError &&
      !executionError.isContention &&
      !executionError.isCancelled &&
      !NON_FALLBACK_CODES.has(executionError.code) &&
      options.allowCompatibilityFallback &&
      ir.alternativePathways.length > 0
    ) {
      const primaryPrivRank = getPrivilegeRank(ir.executionPathway.requiredAuthority);
      const candidateFallback = ir.alternativePathways.find((alt) => {
        if (!alt.availableNow) return false;
        if (alt.integrationTier > ir.executionPathway.integrationTier) return false;
        const impl = this.deps.catalogue.getManufacturerImplementation(alt.implementationId);
        if (!impl) return false;
        if (getPrivilegeRank(impl.requiredAuthority) > primaryPrivRank) return false;
        return true;
      });
      if (candidateFallback) {
        const altImpl = this.deps.catalogue.getManufacturerImplementation(candidateFallback.implementationId);
        if (altImpl) {
          const fallbackIr = await this.deps.uoic.compile({
            operationKey: ir.genericOperation.operationKey,
            parameters: ir.normalizedIntent.parameters,
            mode: ir.normalizedIntent.mode,
            priority: ir.normalizedIntent.priority,
            actorId: options.actorId,
            targetDeviceId: ir.normalizedIntent.targetDeviceId,
            preferredManufacturerId: altImpl.manufacturerId,
            preferredPlatform: altImpl.supportedOs[0],
            allowFallbackPathways: false,
          });
          const samePhysicalTarget =
            (fallbackIr.selectedTarget.deviceId ?? null) === (ir.selectedTarget.deviceId ?? null);
          const noPrivilegeEscalation =
            getPrivilegeRank(fallbackIr.executionPathway.requiredAuthority) <= primaryPrivRank &&
            fallbackIr.executionPathway.integrationTier <= ir.executionPathway.integrationTier;
          if (
            fallbackIr.executable &&
            fallbackIr.authorizationCheck.authorized &&
            samePhysicalTarget &&
            noPrivilegeEscalation
          ) {
            const fbRes = await this.executeCompiledIR(fallbackIr, {
              ...options,
              allowCompatibilityFallback: false,
            });
            return {
              ...fbRes,
              fallbackUsed: true,
              fallbackReason: `Primary implementation "${ir.selectedImplementation.implementationId}" failed (${executionError.code}); succeeded via non-escalating fallback "${altImpl.implementationId}".`,
            };
          }
        }
      }
    }

    if (executionError) {
      const status: UeclExecutionResult['status'] = executionError.isCancelled
        ? 'cancelled'
        : executionError.isContention
          ? 'blocked_resource_contention'
          : 'failed';
      await this.deps.security.recordAudit({
        category: 'orchestration',
        actorId: options.actorId,
        action: 'uecl_execution_failed',
        targetSystemId: ir.selectedTarget.systemId ?? ir.selectedTarget.deviceId,
        outcome: status === 'blocked_resource_contention' ? 'denied' : 'failure',
        details: {
          executionId,
          irId: ir.irId,
          operationKey: ir.genericOperation.operationKey,
          code: executionError.code,
          message: executionError.message,
        },
      });
      await this.deps.saie.recordOutcomeFeedback({
        actorId: options.actorId,
        sourceNodeId: localNodeId,
        systemId: ir.selectedTarget.systemId ?? localNodeId,
        capabilityId: ir.genericOperation.genericCapabilityId,
        resourceKey,
        actionType: 'orchestration_step',
        succeeded: false,
        latencyMs: Math.max(1, Date.now() - startedMs),
        contentionOccurred: Boolean(executionError.isContention),
        errorCode: executionError.code,
      });
      const failResult = makeFailResult(status, executionError.code, executionError.message, {
        uralArbitrated,
        uralLeaseId: acquiredLeaseId,
      });
      if (this.executionOutcomeListener) {
        await this.executionOutcomeListener({
          executionId,
          irId: ir.irId,
          operationKey: ir.genericOperation.operationKey,
          genericCapabilityId: ir.genericOperation.genericCapabilityId,
          executedMethod: instruction.method,
          implementationId: ir.selectedImplementation.implementationId,
          targetSystemId: ir.selectedTarget.systemId,
          targetDeviceId: ir.selectedTarget.deviceId,
          targetNodeId: ir.selectedTarget.nodeId || localNodeId,
          succeeded: false,
          status,
          durationMs: failResult.durationMs,
          errorCode: executionError.code,
          errorMessage: executionError.message,
          summary: failResult.summary,
          delegatedToCab: instruction.method === 'usic_bus_operation',
        });
      }
      return failResult;
    }

    // 6. Strict outcome verification (required fields + SHA-256 digest + honest provenance)
    const outputObj = rawOutput ?? {};
    const verification = this.verifyOutcome(ir, outputObj, provenanceLevel);
    const completedAt = new Date().toISOString();
    const durationMs = Math.max(1, Date.now() - startedMs);

    await this.deps.security.recordAudit({
      category: 'orchestration',
      actorId: options.actorId,
      action: 'uecl_execution_completed',
      targetSystemId: ir.selectedTarget.systemId ?? ir.selectedTarget.deviceId ?? localNodeId,
      outcome: verification.verified ? 'allowed' : 'failure',
      details: {
        executionId,
        irId: ir.irId,
        operationKey: ir.genericOperation.operationKey,
        implementationId: ir.selectedImplementation.implementationId,
        verified: verification.verified,
        outputDigestSha256: verification.outputDigestSha256,
        provenanceLevel: verification.provenanceLevel,
      },
    });

    await this.deps.saie.recordOutcomeFeedback({
      actorId: options.actorId,
      sourceNodeId: localNodeId,
      systemId: ir.selectedTarget.systemId ?? localNodeId,
      capabilityId: ir.genericOperation.genericCapabilityId,
      resourceKey,
      actionType: 'orchestration_step',
      succeeded: verification.verified,
      latencyMs: durationMs,
      contentionOccurred: false,
    });

    // Track native forwarding bridges invoked during this execution (FEX ThunkLibs + Box64 wrappedlibs telemetry)
    const nativeBridgesInvoked: string[] = [];
    if (instruction.method === 'usic_bus_operation') {
      nativeBridgesInvoked.push('bridge.usic.connector_forward');
      this.nativeBridges.recordInvocation('bridge.usic.connector_forward');
    } else if (instruction.method === 'local_host_inspector') {
      const bId =
        ir.genericOperation.operationKey === 'op.security.verify_sdim_identity'
          ? 'bridge.crypto.sha256_native'
          : 'bridge.os.host_telemetry_native';
      nativeBridgesInvoked.push(bId);
      this.nativeBridges.recordInvocation(bId);
    } else if (instruction.method === 'upf_protocol_frame') {
      nativeBridgesInvoked.push('bridge.upf.protocol_codec');
      this.nativeBridges.recordInvocation('bridge.upf.protocol_codec');
    }
    if (!nativeBridgesInvoked.includes('bridge.crypto.sha256_native')) {
      nativeBridgesInvoked.push('bridge.crypto.sha256_native');
      this.nativeBridges.recordInvocation('bridge.crypto.sha256_native');
    }

    const effectiveBackendId =
      options.preferredBackend && options.preferredBackend !== 'auto'
        ? options.preferredBackend
        : ir.translationBackend?.selectedBackendId ?? 'static-ssa-compiler';
    const effectivePathwayMode =
      effectiveBackendId === 'safe-interpreter-fallback'
        ? 'interpreted_fallback'
        : ir.translationBackend?.executionPathwayMode ?? 'native_forwarded';

    const finalResult: UeclExecutionResult = {
      executionId,
      irId: ir.irId,
      operationKey: ir.genericOperation.operationKey,
      succeeded: verification.verified,
      status: verification.verified ? 'completed' : 'failed',
      startedAt,
      completedAt,
      durationMs,
      executedMethod: instruction.method,
      executedImplementationId: ir.selectedImplementation.implementationId,
      fallbackUsed: false,
      targetSystemId: ir.selectedTarget.systemId,
      targetDeviceId: ir.selectedTarget.deviceId,
      targetNodeId: ir.selectedTarget.nodeId || localNodeId,
      uralLeaseId: acquiredLeaseId,
      uralArbitrated,
      output: outputObj,
      verification,
      error: verification.verified
        ? undefined
        : {
            code: 'OUTPUT_VERIFICATION_FAILED',
            message: verification.summary,
          },
      summary: verification.verified
        ? `Executed "${ir.genericOperation.operationKey}" via ${ir.selectedImplementation.manufacturerName} (${instruction.method}, backend: ${effectiveBackendId}) and verified output.`
        : verification.summary,
      translationBackendId: effectiveBackendId,
      executionPathwayMode: effectivePathwayMode,
      nativeBridgesInvoked,
      appliedProfileId: ir.appliedCompatibilityProfile?.resolvedProfileId,
    };

    if (this.executionOutcomeListener) {
      await this.executionOutcomeListener({
        executionId,
        irId: ir.irId,
        operationKey: ir.genericOperation.operationKey,
        genericCapabilityId: ir.genericOperation.genericCapabilityId,
        executedMethod: instruction.method,
        implementationId: ir.selectedImplementation.implementationId,
        targetSystemId: ir.selectedTarget.systemId,
        targetDeviceId: ir.selectedTarget.deviceId,
        targetNodeId: ir.selectedTarget.nodeId || localNodeId,
        succeeded: finalResult.succeeded,
        status: finalResult.status,
        durationMs,
        errorCode: finalResult.error?.code,
        errorMessage: finalResult.error?.message,
        summary: finalResult.summary,
        delegatedToCab: instruction.method === 'usic_bus_operation',
      });
    }

    return finalResult;
  }

  private verifyOutcome(
    ir: UoicCompiledIR,
    output: Record<string, unknown>,
    provenanceLevel: HardwareProvenanceLevel
  ): UeclVerificationOutcome {
    const reqFields = ir.verificationRequirements.requiredOutputFields;
    const missingFields: string[] = [];
    const checkedFields: string[] = [];

    for (const field of reqFields) {
      checkedFields.push(field);
      const val = getNestedField(output, field);
      if (val === undefined || val === null) {
        missingFields.push(field);
      }
    }

    const nonEmptyOk = !ir.verificationRequirements.requireNonEmptyResult || Object.keys(output).length > 0;
    const verified = nonEmptyOk && missingFields.length === 0;
    const outputDigestSha256 = computeDigest(output);

    return {
      verified,
      checkedFields,
      missingFields,
      outputDigestSha256,
      provenanceLevel,
      summary: verified
        ? `Verified ${checkedFields.length} required output field(s); digest ${outputDigestSha256.slice(0, 12)} (provenance: ${provenanceLevel}).`
        : !nonEmptyOk
          ? 'Verification failed: execution returned an empty output object.'
          : `Verification failed: missing required output field(s): ${missingFields.join(', ')}.`,
    };
  }

  /**
   * Stage 2: Explains clearly why a given executor/adapter was selected for a compiled UOIC-IR,
   * or why no supported executor exists on this platform.
   */
  selectExecutorWithExplanation(ir: UoicCompiledIR): {
    supported: boolean;
    preferredMode: 'native' | 'translated' | 'compatibility_fallback' | 'none';
    selectedExecutorId: string | null;
    selectedMethod: string | null;
    explanation: string;
    limitations: string[];
  } {
    const runtimeProbe = probeRuntimeCompatibilityEngines();
    const limitations: string[] = [];

    if (!ir.executable || !ir.selectedImplementation || ir.instructions.length === 0) {
      return {
        supported: false,
        preferredMode: 'none',
        selectedExecutorId: null,
        selectedMethod: null,
        explanation: `No supported executor is available for "${ir.genericOperation.operationKey}": ${ir.blockingReasons.join(' | ') || 'target or permission requirements unmet'}.`,
        limitations: [...ir.blockingReasons],
      };
    }

    const inst = ir.instructions[0]!;
    const backendId = ir.translationBackend?.selectedBackendId ?? 'native-direct-forward';
    const pathwayMode = ir.translationBackend?.executionPathwayMode ?? 'native_forwarded';
    const isNative = pathwayMode === 'native_forwarded' || backendId === 'native-direct-forward';
    const preferredMode: 'native' | 'translated' | 'compatibility_fallback' = isNative
      ? 'native'
      : backendId === 'safe-interpreter-fallback'
        ? 'compatibility_fallback'
        : 'translated';

    for (const eng of runtimeProbe.engines) {
      if (!eng.installedOnThisHost && eng.engineId !== 'native_host') {
        limitations.push(`${eng.displayName}: ${eng.limitationNote}`);
      }
    }

    return {
      supported: true,
      preferredMode,
      selectedExecutorId: `${ir.selectedImplementation.implementationId}::${backendId}`,
      selectedMethod: inst.method,
      explanation: isNative
        ? `Selected native executor "${ir.selectedImplementation.implementationId}" (${inst.method}) on ${runtimeProbe.hostPlatform}/${runtimeProbe.hostArch} — avoids unnecessary emulation overhead while honoring SDIM/URAL/SecurityEngine controls.`
        : `Selected ${preferredMode} executor "${ir.selectedImplementation.implementationId}" via backend "${backendId}" (${inst.method}); translation cannot synthesize missing hardware capabilities or permissions.`,
      limitations,
    };
  }

  /**
   * Stage 2: Executes a validated UOIC multi-step plan wave-by-wave respecting task dependencies,
   * returning per-task executor rationale and failing accurately if any step has no supported executor.
   */
  async executeMultiStepPlan(
    plan: UoicMultiStepPlan,
    options: UeclExecutionOptions
  ): Promise<{
    planId: string;
    succeeded: boolean;
    completedTaskIds: string[];
    failedTaskId?: string;
    taskResults: Array<{
      taskId: string;
      executorChoice: ReturnType<UniversalExecutionCompatibilityLayer['selectExecutorWithExplanation']>;
      result?: UeclExecutionResult;
      skipped?: boolean;
      error?: string;
    }>;
    summary: string;
  }> {
    if (!plan.valid) {
      return {
        planId: plan.planId,
        succeeded: false,
        completedTaskIds: [],
        taskResults: plan.tasks.map((t) => ({
          taskId: t.taskId,
          executorChoice: this.selectExecutorWithExplanation(t.compiledIr),
          skipped: true,
          error: t.blockingReasons.join(' | ') || 'Plan failed pre-execution validation.',
        })),
        summary: `Refused to execute invalid UOIC plan "${plan.planId}": ${plan.validationErrors.join(' | ')}`,
      };
    }

    const byId = new Map(plan.tasks.map((t) => [t.taskId, t]));
    const taskResults: Array<{
      taskId: string;
      executorChoice: ReturnType<UniversalExecutionCompatibilityLayer['selectExecutorWithExplanation']>;
      result?: UeclExecutionResult;
      skipped?: boolean;
      error?: string;
    }> = [];
    const completedTaskIds: string[] = [];
    let failedTaskId: string | undefined;

    for (const wave of plan.parallelWaves) {
      if (failedTaskId) {
        for (const taskId of wave) {
          const task = byId.get(taskId)!;
          taskResults.push({
            taskId,
            executorChoice: this.selectExecutorWithExplanation(task.compiledIr),
            skipped: true,
            error: `Skipped because upstream task "${failedTaskId}" failed.`,
          });
        }
        continue;
      }

      const waveOutcomes = await Promise.all(
        wave.map(async (taskId) => {
          const task = byId.get(taskId)!;
          const choice = this.selectExecutorWithExplanation(task.compiledIr);
          if (!choice.supported) {
            return {
              taskId,
              executorChoice: choice,
              error: choice.explanation,
            };
          }
          const res = await this.executeCompiledIR(task.compiledIr, options);
          return {
            taskId,
            executorChoice: choice,
            result: res,
            error: res.succeeded ? undefined : res.error?.message ?? res.summary,
          };
        })
      );

      for (const out of waveOutcomes) {
        taskResults.push(out);
        if (out.result?.succeeded) {
          completedTaskIds.push(out.taskId);
        } else if (!failedTaskId) {
          failedTaskId = out.taskId;
        }
      }
    }

    const succeeded = !failedTaskId && completedTaskIds.length === plan.tasks.length;
    return {
      planId: plan.planId,
      succeeded,
      completedTaskIds,
      failedTaskId,
      taskResults,
      summary: succeeded
        ? `Executed all ${completedTaskIds.length} task(s) across ${plan.parallelWaves.length} wave(s) of plan "${plan.planId}".`
        : `Plan "${plan.planId}" stopped at task "${failedTaskId}" (${completedTaskIds.length}/${plan.tasks.length} tasks completed).`,
    };
  }

  /**
   * Stage 11: Honest 6-state Support & Verification Matrix across SoSC's 5-tier integration hierarchy
   * (Application/Service, Privileged Native, OS Integration, Driver/Hardware, Authorised Firmware/OEM)
   * plus FEX/Box64/QEMU runtime compatibility engines.
   * Never marks simulated, untested, or host-absent hardware interfaces as hardware_verified.
   */
  async buildAdapterSupportMatrix(): Promise<{
    inspectedAt: string;
    hostPlatform: NodeJS.Platform;
    hostArch: SupportedCpuArch;
    runtimeCompatibility: ReturnType<typeof probeRuntimeCompatibilityEngines>;
    adapters: Array<{
      adapterId: string;
      name: string;
      integrationTier:
        | 'application_and_service'
        | 'privileged_native'
        | 'operating_system'
        | 'driver_and_hardware'
        | 'authorised_firmware_and_oem';
      verificationStatus: AdapterVerificationStatus;
      availableOnThisHost: boolean;
      authorizationRequired: string;
      limitationOrEvidence: string;
    }>;
  }> {
    const runtimeCompatibility = probeRuntimeCompatibilityEngines();
    const envProbes = await this.deps.privilegeRouter.inspectAvailableEnvironments();
    const udcrDevices = this.deps.udcr.listDevices();
    const hasPhysicalUdcrDevice = udcrDevices.some((d) =>
      ['connected', 'permitted', 'operational'].includes(d.highestVerifiedStage)
    );

    const adapters: Array<{
      adapterId: string;
      name: string;
      integrationTier:
        | 'application_and_service'
        | 'privileged_native'
        | 'operating_system'
        | 'driver_and_hardware'
        | 'authorised_firmware_and_oem';
      verificationStatus: AdapterVerificationStatus;
      availableOnThisHost: boolean;
      authorizationRequired: string;
      limitationOrEvidence: string;
    }> = [
      {
        adapterId: 'adapter.usic.bus_and_rest',
        name: 'USIC Application & Service Connectors (Bus / REST / WebSocket / TCP / UDP)',
        integrationTier: 'application_and_service',
        verificationStatus: 'software_tested',
        availableOnThisHost: true,
        authorizationRequired: 'SecurityEngine capability grant + SDIM session',
        limitationOrEvidence: 'Verified in automated integration tests across live loopback sockets and connectors.',
      },
      {
        adapterId: 'adapter.os.host_runtime',
        name: `Local Host OS Telemetry & Confined File I/O (${process.platform}/${runtimeCompatibility.hostArch})`,
        integrationTier: 'operating_system',
        verificationStatus: 'software_tested',
        availableOnThisHost: true,
        authorizationRequired: 'SecurityEngine scoped host:* grants + confined workspace boundary',
        limitationOrEvidence: 'Reads real OS metrics via node:os and confined workspace paths; non-privileged host user.',
      },
      ...envProbes.map((p) => ({
        adapterId: `adapter.priv.${p.pathwayId}`,
        name: p.displayName,
        integrationTier: (p.platform === 'linux' && p.pathwayId.includes('root')
          ? 'privileged_native'
          : p.pathwayId.includes('knox') || p.pathwayId.includes('device_owner')
            ? 'authorised_firmware_and_oem'
            : 'operating_system') as
          | 'application_and_service'
          | 'privileged_native'
          | 'operating_system'
          | 'driver_and_hardware'
          | 'authorised_firmware_and_oem',
        verificationStatus: (p.available && p.verifiedLive ? 'software_tested' : 'unavailable') as AdapterVerificationStatus,
        availableOnThisHost: p.available && p.verifiedLive,
        authorizationRequired: 'Explicit operator approval + SDIM attestation + PrivilegeExecutionRouter grant',
        limitationOrEvidence: p.notes,
      })),
      ...runtimeCompatibility.engines.map((eng) => ({
        adapterId: `adapter.compat.${eng.engineId}`,
        name: eng.displayName,
        integrationTier: 'privileged_native' as const,
        verificationStatus: eng.verificationStatus,
        availableOnThisHost: eng.installedOnThisHost,
        authorizationRequired: 'UOIC compatibility profile + URAL lease + SecurityEngine grant',
        limitationOrEvidence: eng.limitationNote,
      })),
      {
        adapterId: 'adapter.hardware.usb_ble_can_serial',
        name: 'Direct Hardware Peripherals (USB / Serial / BLE / CAN / Industrial Bus)',
        integrationTier: 'driver_and_hardware',
        verificationStatus: hasPhysicalUdcrDevice ? 'hardware_verified' : 'unavailable',
        availableOnThisHost: hasPhysicalUdcrDevice,
        authorizationRequired: 'PhysicalTargetLock + URAL exclusive lease + OS device node permissions',
        limitationOrEvidence: hasPhysicalUdcrDevice
          ? `${udcrDevices.length} UDCR device(s) observed at connected/operational stage.`
          : 'No physically attached hardware verified on this host container; software protocol codecs remain software_tested only.',
      },
      {
        adapterId: 'adapter.oem.developer_and_firmware',
        name: 'OEM Developer APIs, Enterprise MDM / Samsung Knox & User-Owned Firmware Interfaces',
        integrationTier: 'authorised_firmware_and_oem',
        verificationStatus: 'declared_capability',
        availableOnThisHost: false,
        authorizationRequired: 'Manufacturer SDK credentials, enrolled device owner / Knox license, and hardware validation',
        limitationOrEvidence:
          'Modular manufacturer capability descriptors catalogued in ManufacturerCapabilityRegistry; physical OEM validation requires enrolled target hardware.',
      },
    ];

    return {
      inspectedAt: new Date().toISOString(),
      hostPlatform: process.platform,
      hostArch: runtimeCompatibility.hostArch,
      runtimeCompatibility,
      adapters,
    };
  }
}

