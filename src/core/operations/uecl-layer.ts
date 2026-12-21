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
import { UniversalOperationCatalogue } from './catalogue.js';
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
import { UniversalOperationCompiler } from './uoic-compiler.js';

function detectHostOs(): SupportedPlatformOs {
  if (process.platform === 'linux') return 'linux';
  if (process.platform === 'win32') return 'windows';
  if (process.platform === 'darwin') return 'macos';
  return 'cross_platform';
}

function detectHostArch(): SupportedCpuArch {
  if (process.arch === 'x64') return 'x64';
  if (process.arch === 'arm64') return 'arm64';
  if (process.arch === 'arm') return 'arm32';
  return 'any';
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
export class UniversalExecutionCompatibilityLayer {
  readonly specVersion = UECL_SPEC_VERSION;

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
    }
  ) {}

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

    // 3. Enforce compiled executability and explicit operator approval boundary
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

    // 4. Execute through existing SoSC subsystems with mandatory URAL arbitration
    let acquiredLeaseId: string | undefined;
    let uralArbitrated = false;
    let rawOutput: Record<string, unknown> | undefined;
    let provenanceLevel: HardwareProvenanceLevel = ir.selectedTarget.provenanceLevel;
    let executionError: { code: string; message: string; isContention?: boolean } | undefined;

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
          } else if (opId === 'op.inbox.file.receive' && !instruction.parameters.contentBase64) {
            const rawContent = Buffer.from(String(instruction.parameters.content ?? ''), 'utf8');
            translatedInput = {
              fileName: String(instruction.parameters.fileName ?? instruction.parameters.filename ?? 'artifact.txt'),
              contentBase64: rawContent.toString('base64'),
              expectedSha256: crypto.createHash('sha256').update(rawContent).digest('hex'),
            };
          }

          // Delegate strictly to CentralApplicationBrain (which enforces SDIM, SecurityEngine, SAIE, URAL, Bus & failover)
          const cabRes = await this.deps.brain.executeCoordinatedOperation({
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
          });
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
            mode: ir.genericOperation.constraints.mutatesDeviceState ? 'exclusive' : 'shared',
            priority: ir.normalizedIntent.priority,
            ttlSeconds: Math.max(15, Math.ceil(instruction.timeoutMs / 1000) + 15),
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

        // Dispatch to the exact native/protocol subsystem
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
          const protoId = (ir.selectedImplementation.targetMapping.upfProtocolId ?? 'modbus_tcp') as IndustrialProtocolId;
          const frameOp = ir.selectedImplementation.targetMapping.upfFrameOperation ?? instruction.actionIdentifier;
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
          provenanceLevel = options.simulatedHardwareMode ? 'simulated' : 'physically_available';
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
      }
    } catch (err) {
      executionError = {
        code: 'UECL_DISPATCH_EXCEPTION',
        message: (err as Error).message,
      };
    } finally {
      // Release lease acquired directly by UECL (CAB releases its own lease)
      if (acquiredLeaseId && instruction.method !== 'usic_bus_operation') {
        try {
          await this.deps.arbitrator.releaseLeaseWithPromotion(acquiredLeaseId, {
            actorSystemId: options.actorId,
          });
        } catch {
          // Best-effort cleanup if already reclaimed by revocation interrupt
        }
      }
    }

    // 5. Non-escalating compatibility fallback (only if explicitly permitted and not blocked by contention/revocation)
    if (
      executionError &&
      !executionError.isContention &&
      options.allowCompatibilityFallback &&
      ir.alternativePathways.length > 0
    ) {
      const candidateFallback = ir.alternativePathways.find(
        (alt) => alt.availableNow && alt.integrationTier <= ir.executionPathway.integrationTier
      );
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
          if (fallbackIr.executable) {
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
      const status: UeclExecutionResult['status'] = executionError.isContention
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
      return makeFailResult(status, executionError.code, executionError.message, {
        uralArbitrated,
        uralLeaseId: acquiredLeaseId,
      });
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

    return {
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
        ? `Executed "${ir.genericOperation.operationKey}" via ${ir.selectedImplementation.manufacturerName} (${instruction.method}) and verified output.`
        : verification.summary,
    };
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
}
