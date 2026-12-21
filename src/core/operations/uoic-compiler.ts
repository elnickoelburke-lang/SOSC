import crypto from 'node:crypto';
import os from 'node:os';
import type { CentralApplicationBrain } from '../brain/central-brain.js';
import { DACP_SCOPE, type DacpNodeEngine } from '../dacp/protocol.js';
import { ORCHESTRATOR_SYSTEM_ID } from '../orchestration/types.js';
import type { UniversalDeviceCapabilityRegistry } from '../discovery/udcr.js';
import type { PrivilegeExecutionRouter } from '../eac/privilege-router.js';
import type { CapabilityRegistry } from '../registry/registry.js';
import type { SdimSecurityKernel } from '../sdim/engine.js';
import type { SecurityEngine } from '../security/engine.js';
import type { ResourceArbitrator } from '../udca/arbitrator.js';
import type { UniversalNodeIdentityManager } from '../udca/identity.js';
import type { UniversalProtocolFabric } from '../upf/fabric.js';
import { UniversalOperationCatalogue } from './catalogue.js';
import {
  GenericCapabilityOperationDef,
  ManufacturerImplementationDef,
  NormalizedOperationalIntent,
  OperationParameterField,
  SupportedCpuArch,
  SupportedPlatformOs,
  UOIC_IR_VERSION,
  UoicAlternativePathway,
  UoicCompiledIR,
  UoicCompileRequest,
  UoicDeviceInstruction,
  UoicIRValidationReport,
  UoicPrerequisiteEvaluation,
} from './types.js';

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

function validateParametersAgainstSchema(
  params: Record<string, unknown>,
  schema: OperationParameterField[]
): { normalized: Record<string, unknown>; errors: string[] } {
  const normalized: Record<string, unknown> = { ...params };
  const errors: string[] = [];

  for (const field of schema) {
    let val = normalized[field.name];
    if (val === undefined || val === null || val === '') {
      if (field.defaultValue !== undefined) {
        val = field.defaultValue;
        normalized[field.name] = val;
      } else if (field.required) {
        errors.push(`Missing required input parameter "${field.name}" (${field.type}).`);
        continue;
      } else {
        continue;
      }
    }

    if (field.type === 'number') {
      const num = typeof val === 'number' ? val : Number(val);
      if (!Number.isFinite(num)) {
        errors.push(`Parameter "${field.name}" must be a finite number.`);
        continue;
      }
      if (field.min !== undefined && num < field.min) {
        errors.push(`Parameter "${field.name}" (${num}) is below minimum ${field.min}.`);
      }
      if (field.max !== undefined && num > field.max) {
        errors.push(`Parameter "${field.name}" (${num}) exceeds maximum ${field.max}.`);
      }
      normalized[field.name] = num;
    } else if (field.type === 'boolean') {
      if (typeof val === 'string') {
        normalized[field.name] = val.toLowerCase() === 'true';
      } else if (typeof val !== 'boolean') {
        errors.push(`Parameter "${field.name}" must be a boolean.`);
      }
    } else if (field.type === 'string') {
      if (typeof val !== 'string') {
        errors.push(`Parameter "${field.name}" must be a string.`);
      }
    }

    if (field.allowedValues && field.allowedValues.length > 0) {
      if (!field.allowedValues.includes(normalized[field.name] as string | number)) {
        errors.push(
          `Parameter "${field.name}" value "${String(normalized[field.name])}" is not in allowed set [${field.allowedValues.join(', ')}].`
        );
      }
    }
  }

  return { normalized, errors };
}

/**
 * Universal Operation-to-Instruction Compiler (UOIC).
 *
 * Translates high-level operational intent into a typed, versioned, platform-independent
 * Intermediate Representation (UOIC-IR v1.0) and device-specific validated instructions.
 *
 * Architectural invariants:
 * - Strictly separates COMPILATION from EXECUTION (calling `compile` never mutates hardware or executes commands).
 * - Never bypasses SDIM, SecurityEngine, DACP revocation, PrivilegeExecutionRouter, or URAL arbitration.
 * - Never marks a generic Layer A operation executable without a verified, authorised Layer B pathway.
 */
export class UniversalOperationCompiler {
  constructor(
    private readonly deps: {
      catalogue: UniversalOperationCatalogue;
      registry: CapabilityRegistry;
      udcr: UniversalDeviceCapabilityRegistry;
      security: SecurityEngine;
      sdim: SdimSecurityKernel;
      arbitrator: ResourceArbitrator;
      nodeIdentity: UniversalNodeIdentityManager;
      upf: UniversalProtocolFabric;
      brain: CentralApplicationBrain;
      privilegeRouter?: PrivilegeExecutionRouter;
      dacp?: DacpNodeEngine;
    }
  ) {}

  /**
   * Step 1: Parse and normalize natural-language or structured operational intent
   * against the Layer A generic operation catalogue.
   */
  parseAndNormalizeIntent(req: UoicCompileRequest): {
    normalized: NormalizedOperationalIntent;
    genericOperation?: GenericCapabilityOperationDef;
    parseErrors: string[];
  } {
    const parseErrors: string[] = [];
    const actorId = (req.actorId ?? '').trim();
    if (!actorId) {
      parseErrors.push('actorId is required to compile an operational intent.');
    }

    let op: GenericCapabilityOperationDef | undefined;
    if (req.operationKey?.trim()) {
      op = this.deps.catalogue.getGenericOperation(req.operationKey.trim());
      if (!op) {
        parseErrors.push(`Unknown Layer A generic operation "${req.operationKey.trim()}".`);
      }
    } else if (req.intentText?.trim()) {
      const lowered = req.intentText.trim().toLowerCase();
      const allOps = this.deps.catalogue.listGenericOperations();
      // Deterministic scoring across exact key, aliases, title, and token overlap
      let bestScore = 0;
      let bestOp: GenericCapabilityOperationDef | undefined;
      const tokens = lowered.split(/[^a-z0-9_.-]+/).filter((t) => t.length >= 3);

      for (const candidate of allOps) {
        let score = 0;
        if (lowered.includes(candidate.operationKey.toLowerCase())) score += 100;
        if (lowered.includes(candidate.genericCapabilityId.toLowerCase())) score += 80;
        for (const alias of candidate.aliases) {
          if (lowered.includes(alias.toLowerCase())) score += 60;
        }
        const hay = `${candidate.title} ${candidate.description} ${candidate.aliases.join(' ')}`.toLowerCase();
        for (const tok of tokens) {
          if (hay.includes(tok)) score += 10;
        }
        if (score > bestScore) {
          bestScore = score;
          bestOp = candidate;
        }
      }
      if (bestOp && bestScore >= 20) {
        op = bestOp;
      } else {
        parseErrors.push(
          `Could not resolve operational intent "${req.intentText.trim()}" to any Layer A generic operation in the catalogue.`
        );
      }
    } else {
      parseErrors.push('Either operationKey or intentText must be supplied.');
    }

    const rawParams = req.parameters && typeof req.parameters === 'object' ? { ...req.parameters } : {};
    let normalizedParams = rawParams;
    if (op) {
      const validated = validateParametersAgainstSchema(rawParams, op.inputSchema);
      normalizedParams = validated.normalized;
      parseErrors.push(...validated.errors);
    }

    // Extract manufacturer hint from intentText if not explicitly supplied
    let preferredManufacturerId = req.preferredManufacturerId?.trim().toLowerCase() || undefined;
    if (!preferredManufacturerId && req.intentText) {
      const low = req.intentText.toLowerCase();
      if (low.includes('siemens') || low.includes('simatic')) preferredManufacturerId = 'siemens';
      else if (low.includes('rockwell') || low.includes('allen-bradley')) preferredManufacturerId = 'rockwell_automation';
      else if (low.includes('samsung') || low.includes('knox')) preferredManufacturerId = 'samsung';
      else if (low.includes('windows') || low.includes('microsoft')) preferredManufacturerId = 'microsoft';
      else if (low.includes('android')) preferredManufacturerId = 'google_android';
      else if (low.includes('linux')) preferredManufacturerId = 'linux_foundation';
    }

    const normalized: NormalizedOperationalIntent = {
      intentId: `int_${crypto.randomBytes(6).toString('hex')}`,
      rawIntentText: req.intentText?.trim() || undefined,
      operationKey: op?.operationKey ?? req.operationKey?.trim() ?? 'unresolved',
      genericCapabilityId: op?.genericCapabilityId ?? 'unresolved',
      parameters: normalizedParams,
      mode: req.mode === 'autonomous_routine' ? 'autonomous_routine' : 'single_action',
      priority: Math.max(0, Math.min(100, Math.round(req.priority ?? 50))),
      actorId: actorId || 'unknown',
      targetDeviceId: req.targetDeviceId?.trim() || undefined,
      targetSystemId: req.targetSystemId?.trim() || undefined,
      targetNodeId: req.targetNodeId?.trim() || undefined,
      preferredPlatform: req.preferredPlatform,
      preferredManufacturerId,
      requireHardwareVerified: Boolean(req.requireHardwareVerified),
      normalizedAt: new Date().toISOString(),
    };

    return { normalized, genericOperation: op, parseErrors };
  }

  /**
   * Steps 2–10: Full compilation pipeline producing a typed, versioned UOIC-IR v1.0 execution plan.
   */
  async compile(req: UoicCompileRequest): Promise<UoicCompiledIR> {
    const compiledAt = new Date().toISOString();
    const irId = `ir_${crypto.randomBytes(6).toString('hex')}`;
    const localNodeId = this.deps.nodeIdentity.getNodeId();
    const hostOs = detectHostOs();
    const hostArch = detectHostArch();

    const { normalized, genericOperation, parseErrors } = this.parseAndNormalizeIntent(req);
    const intentHashSha256 = crypto
      .createHash('sha256')
      .update(JSON.stringify(normalized))
      .digest('hex');

    const fallbackOp: GenericCapabilityOperationDef = genericOperation ?? {
      operationKey: normalized.operationKey,
      genericCapabilityId: 'unresolved',
      title: 'Unresolved Operation',
      description: 'Operation could not be resolved against the Layer A catalogue.',
      category: 'host_telemetry',
      aliases: [],
      inputSchema: [],
      outputSchema: [],
      prerequisites: [],
      constraints: { maxExecutionTimeoutMs: 5000, idempotent: true, mutatesDeviceState: false },
      requiredPrivilege: 'standard_user_or_app',
      riskTier: 'standard',
      expectedOutcomes: [],
      verificationSpec: { requiredOutputFields: [], requireNonEmptyResult: true, requireDigestIntegrity: true },
      defaultResourceKeyPattern: 'unresolved',
      supportsRoutineMode: false,
      version: '1.0.0',
    };

    const blockingReasons: string[] = [...parseErrors];

    // Check mode compatibility
    if (genericOperation && normalized.mode === 'autonomous_routine' && !genericOperation.supportsRoutineMode) {
      blockingReasons.push(
        `Operation "${genericOperation.operationKey}" prohibits autonomous routine execution (single-action only).`
      );
    }

    // 2. Resolve Layer B manufacturer-specific implementations
    const candidateImpls = genericOperation
      ? this.deps.catalogue.listManufacturerImplementations(genericOperation.operationKey)
      : [];

    const udcrDevice = normalized.targetDeviceId ? this.deps.udcr.getDevice(normalized.targetDeviceId) : undefined;
    const registeredSys = normalized.targetSystemId
      ? this.deps.registry.getSystem(normalized.targetSystemId)
      : undefined;

    // Score & evaluate every candidate Layer B implementation live
    const evaluatedCandidates: Array<{
      impl: ManufacturerImplementationDef;
      evalResult: Awaited<ReturnType<UniversalOperationCatalogue['evaluateImplementationState']>>;
      score: number;
    }> = [];

    for (const impl of candidateImpls) {
      const evalResult = await this.deps.catalogue.evaluateImplementationState({
        implementation: impl,
        targetDeviceId: normalized.targetDeviceId,
        targetSystemId: normalized.targetSystemId ?? impl.targetMapping.preferredSystemId,
        actorId: normalized.actorId,
        hostOs: normalized.preferredPlatform ?? hostOs,
      });

      let score = impl.priorityRank;
      if (evalResult.executable) score += 200;
      if (evalResult.state === 'AUTHORISED') score += 100;
      else if (evalResult.state === 'VERIFIED') score += 60;
      else if (evalResult.state === 'AVAILABLE') score += 40;
      if (normalized.preferredManufacturerId && impl.manufacturerId === normalized.preferredManufacturerId) {
        score += 80;
      }
      if (udcrDevice && impl.manufacturerId.toLowerCase().includes(udcrDevice.oemFamily.toLowerCase())) {
        score += 70;
      }
      if (normalized.preferredPlatform && impl.supportedOs.includes(normalized.preferredPlatform)) {
        score += 50;
      }
      if (
        normalized.targetSystemId &&
        impl.targetMapping.preferredSystemId === normalized.targetSystemId
      ) {
        score += 90;
      }

      evaluatedCandidates.push({ impl, evalResult, score });
    }

    evaluatedCandidates.sort((a, b) => b.score - a.score);
    const chosen = evaluatedCandidates[0];
    const selectedImpl = chosen?.impl;
    const selectedEval = chosen?.evalResult;

    const alternativePathways: UoicAlternativePathway[] = evaluatedCandidates.slice(1).map((c) => ({
      implementationId: c.impl.implementationId,
      manufacturerName: c.impl.manufacturerName,
      executionMethod: c.impl.executionMethod,
      integrationTier: c.impl.integrationTier,
      capabilityState: c.evalResult.state,
      compatibilityStatus: c.impl.compatibilityStatus,
      availableNow: c.evalResult.executable,
      reason: c.evalResult.reason,
    }));

    if (!selectedImpl) {
      blockingReasons.push(
        `No Layer B manufacturer-specific implementation exists for "${fallbackOp.operationKey}".`
      );
    } else if (selectedEval && !selectedEval.executable) {
      blockingReasons.push(selectedEval.reason);
    }

    if (
      normalized.requireHardwareVerified &&
      selectedEval?.provenanceLevel !== 'hardware_verified'
    ) {
      blockingReasons.push(
        `Strict hardware verification requested, but target provenance is "${selectedEval?.provenanceLevel ?? 'declared'}" (not hardware_verified).`
      );
    }

    // 3. Evaluate Central Brain target selection for USIC/federated operations
    let brainTargetNodeId = normalized.targetNodeId ?? localNodeId;
    let brainTargetSystemId =
      normalized.targetSystemId ?? selectedImpl?.targetMapping.preferredSystemId;
    if (selectedImpl?.executionMethod === 'usic_bus_operation' && selectedImpl.targetMapping.usicCapabilityId) {
      const sel = await this.deps.brain.selectOptimalTarget({
        capabilityId: selectedImpl.targetMapping.usicCapabilityId,
        operationId: selectedImpl.targetMapping.usicOperationId,
        preferredSystemId: brainTargetSystemId,
        preferredNodeId: normalized.targetNodeId,
        allowRemote: true,
        requireVerified: false,
      });
      if (sel.found && sel.nodeId && sel.systemId) {
        brainTargetNodeId = sel.nodeId;
        brainTargetSystemId = sel.systemId;
      }
    }

    // 4. Evaluate SDIM, DACP revocation, SecurityEngine permissions, and PrivilegeExecutionRouter
    const sdimLifecycleState = this.deps.sdim.getLifecycleState();
    const sdimAllowed = sdimLifecycleState !== 'REVOKED' && sdimLifecycleState !== 'SUSPENDED';
    if (!sdimAllowed) {
      blockingReasons.push(`Local SDIM identity state "${sdimLifecycleState}" blocks execution.`);
    }

    const allScopesMask =
      DACP_SCOPE.SENSING |
      DACP_SCOPE.ACTUATION |
      DACP_SCOPE.COMMUNICATION |
      DACP_SCOPE.ADMINISTRATIVE;
    const dacpSnap = this.deps.dacp?.getOverviewSnapshot();
    const dacpRevoked = Boolean(
      this.deps.dacp &&
        (dacpSnap?.authorityUncertain ||
          this.deps.dacp.isScopeRevoked(normalized.actorId, allScopesMask) ||
          (normalized.targetDeviceId &&
            this.deps.dacp.isScopeRevoked(normalized.targetDeviceId, allScopesMask)))
    );
    if (dacpRevoked) {
      blockingReasons.push(
        dacpSnap?.authorityUncertain
          ? `DACP authority is uncertain (${dacpSnap.authorityUncertaintyReason ?? 'ledger conflict'}) — fail-closed.`
          : `Actor or target device is revoked in the DACP revocation ledger.`
      );
    }

    const missingPermissions: string[] = [];
    if (selectedImpl && selectedImpl.executionMethod === 'usic_bus_operation' && brainTargetSystemId) {
      const sys = this.deps.registry.getSystem(brainTargetSystemId);
      const capId = selectedImpl.targetMapping.usicCapabilityId ?? fallbackOp.genericCapabilityId;
      const opDef = sys?.contract.operations.find(
        (o) => o.operationId === selectedImpl.targetMapping.usicOperationId
      );
      const reqScopes = Array.from(
        new Set([...selectedImpl.requiredPermissions, ...(opDef?.requiredPermissions ?? [])])
      );
      if (reqScopes.length > 0) {
        const grants = this.deps.security.listGrants().filter((g) => g.status === 'active');
        for (const scope of reqScopes) {
          const has = grants.some(
            (g) =>
              g.subjectSystemId === ORCHESTRATOR_SYSTEM_ID &&
              g.targetSystemId === brainTargetSystemId &&
              g.capabilityId === capId &&
              g.scopes.includes(scope)
          );
          if (!has) missingPermissions.push(scope);
        }
      }
    }

    let selectedPrivilegePathway = undefined;
    let privilegePathwayAuthorized = true;
    if (
      selectedImpl &&
      (selectedImpl.executionMethod === 'privilege_pathway_command' ||
        selectedImpl.requiredAuthority !== 'standard_user_or_app') &&
      this.deps.privilegeRouter
    ) {
      const targetPlatform: 'linux' | 'android' = selectedImpl.requiredAuthority.startsWith('android_')
        ? 'android'
        : 'linux';
      const androidCtx = udcrDevice
        ? this.deps.privilegeRouter.deriveAndroidContextFromUdcr(udcrDevice)
        : undefined;
      const res = await this.deps.privilegeRouter.resolveExecutionPathway({
        actionId: selectedImpl.implementationId,
        requiredPrivilege: selectedImpl.requiredAuthority,
        targetPlatform,
        targetDeviceId: udcrDevice?.deviceId,
        androidContext: androidCtx,
      });
      privilegePathwayAuthorized = res.authorizedPathwayFound;
      selectedPrivilegePathway = res.selectedPathway;
      if (!res.authorizedPathwayFound) {
        const msg = res.missingPrerequisites[0] ?? `Required authority "${selectedImpl.requiredAuthority}" unavailable.`;
        if (!blockingReasons.includes(msg)) blockingReasons.push(msg);
      }
    }

    const authorized =
      sdimAllowed &&
      !dacpRevoked &&
      missingPermissions.length === 0 &&
      privilegePathwayAuthorized;

    // 5. Evaluate URAL resource arbitration preview (non-mutating during compile!)
    const resourceKey =
      udcrDevice
        ? `device:${udcrDevice.deviceId}:${fallbackOp.genericCapabilityId}`
        : brainTargetSystemId
          ? `cap:${brainTargetSystemId}:${fallbackOp.genericCapabilityId}`
          : fallbackOp.defaultResourceKeyPattern;

    const fenced = this.deps.arbitrator
      .listFederationOwnership()
      .some((f) => f.resourceKey === resourceKey && Boolean(f.fencedLocalLeaseId && !f.fenceCleared));
    const activeLeases = this.deps.arbitrator
      .listLeases(false)
      .filter((l) => l.resourceKey === resourceKey);
    const waiters = this.deps.arbitrator
      .listWaitQueue(false)
      .filter((w) => w.resourceKey === resourceKey);
    const policy = this.deps.arbitrator.getResourcePolicy(resourceKey);

    if (fenced) {
      blockingReasons.push(`URAL hardware fence active on resource "${resourceKey}"; clear fence before execution.`);
    }

    // 6. Evaluate explicit prerequisites
    const prerequisitesEvaluation: UoicPrerequisiteEvaluation[] = fallbackOp.prerequisites.map((prereq) => {
      if (prereq === 'connector_registered_and_connected') {
        const sys = brainTargetSystemId ? this.deps.registry.getSystem(brainTargetSystemId) : undefined;
        const met = Boolean(sys && sys.connected && !sys.expired);
        return {
          prerequisite: prereq,
          met,
          detail: met
            ? `System "${brainTargetSystemId}" is registered and connected.`
            : `System "${brainTargetSystemId ?? 'unset'}" is not registered/connected.`,
        };
      }
      if (prereq === 'security_permission_granted') {
        const met = missingPermissions.length === 0;
        return {
          prerequisite: prereq,
          met,
          detail: met
            ? 'All required SecurityEngine scopes are granted.'
            : `Missing SecurityEngine scopes: ${missingPermissions.join(', ')}.`,
        };
      }
      if (prereq === 'upf_protocol_adapter_available') {
        const protoId = selectedImpl?.targetMapping.upfProtocolId;
        const met = Boolean(protoId && this.deps.upf.listAdapters().some((a) => a.protocolId === protoId));
        return {
          prerequisite: prereq,
          met,
          detail: met
            ? `UPF protocol adapter "${protoId}" is registered.`
            : `UPF protocol adapter "${protoId ?? 'none'}" is not registered.`,
        };
      }
      if (prereq === 'sdim_identity_active') {
        return {
          prerequisite: prereq,
          met: sdimAllowed,
          detail: `SDIM lifecycle state is ${sdimLifecycleState}.`,
        };
      }
      if (prereq === 'tier5_firmware_write_authorized' || prereq === 'verified_oem_signing') {
        return {
          prerequisite: prereq,
          met: false,
          detail: 'Tier 5 firmware write authority is not verified on this runtime.',
        };
      }
      if (prereq.startsWith('android_') || prereq.startsWith('samsung_')) {
        return {
          prerequisite: prereq,
          met: privilegePathwayAuthorized && Boolean(selectedPrivilegePathway),
          detail: privilegePathwayAuthorized
            ? `Verified pathway "${selectedPrivilegePathway}".`
            : `Required mobile privilege pathway "${selectedImpl?.requiredAuthority ?? prereq}" not verified.`,
        };
      }
      if (prereq === 'windows_host_agent_reported') {
        const met = hostOs === 'windows';
        return {
          prerequisite: prereq,
          met,
          detail: met ? 'Running on Windows host.' : `Current host OS is ${hostOs}; no Windows agent telemetry active.`,
        };
      }
      return {
        prerequisite: prereq,
        met: Boolean(selectedEval?.executable),
        detail: selectedEval?.reason ?? 'Evaluated against live host environment.',
      };
    });

    // 7. Generate typed, structured device-specific UOIC-IR instructions
    const instructions: UoicDeviceInstruction[] = [];
    if (selectedImpl) {
      const transportProtocol =
        selectedImpl.executionMethod === 'upf_protocol_frame'
          ? selectedImpl.targetMapping.upfProtocolId ?? 'modbus_tcp'
          : selectedImpl.executionMethod === 'usic_bus_operation'
            ? 'sosc_communication_bus'
            : selectedImpl.executionMethod === 'privilege_pathway_command'
              ? selectedPrivilegePathway ?? 'privilege_router'
              : 'local_runtime';

      const actionIdentifier =
        selectedImpl.targetMapping.usicOperationId ??
        selectedImpl.targetMapping.privilegeOperationKey ??
        selectedImpl.targetMapping.upfFrameOperation ??
        selectedImpl.targetMapping.windowsAction ??
        selectedImpl.operationKey;

      instructions.push({
        instructionId: `inst_${crypto.randomBytes(5).toString('hex')}`,
        sequence: 1,
        method: selectedImpl.executionMethod,
        integrationTier: selectedImpl.integrationTier,
        targetSystemId: brainTargetSystemId,
        targetDeviceId: udcrDevice?.deviceId,
        targetNodeId: brainTargetNodeId,
        transportProtocol,
        actionIdentifier,
        parameters: { ...normalized.parameters },
        timeoutMs: fallbackOp.constraints.maxExecutionTimeoutMs,
        expectedOutputFields: fallbackOp.verificationSpec.requiredOutputFields,
        rollbackHint: fallbackOp.constraints.mutatesDeviceState
          ? 'Review audit log and reverse target artifact/state change if partial failure occurs.'
          : undefined,
      });
    }

    const ir: UoicCompiledIR = {
      irId,
      irVersion: UOIC_IR_VERSION,
      compiledAt,
      intentHashSha256,
      normalizedIntent: normalized,
      genericOperation: fallbackOp,
      selectedTarget: {
        targetKind: udcrDevice
          ? 'udcr_device'
          : registeredSys || brainTargetSystemId
            ? 'registered_system'
            : selectedImpl
              ? 'local_host'
              : 'unresolved',
        deviceId: udcrDevice?.deviceId,
        systemId: brainTargetSystemId,
        nodeId: brainTargetNodeId,
        displayName:
          udcrDevice?.displayName ??
          registeredSys?.contract.name ??
          (selectedImpl ? `${selectedImpl.manufacturerName} (${os.hostname()})` : 'Unresolved Target'),
        platform: selectedImpl?.supportedOs.includes(hostOs)
          ? hostOs
          : selectedImpl?.supportedOs[0] ?? hostOs,
        cpuArch: hostArch,
        manufacturer: udcrDevice?.manufacturer ?? selectedImpl?.manufacturerName ?? 'Unknown',
        model: udcrDevice?.model ?? selectedImpl?.supportedModels[0] ?? 'Unknown',
        capabilityState: selectedEval?.state ?? (genericOperation ? 'DECLARED' : 'UNAVAILABLE'),
        provenanceLevel: selectedEval?.provenanceLevel ?? 'declared',
      },
      selectedImplementation: selectedImpl,
      executionPathway: {
        method: selectedImpl?.executionMethod ?? 'none',
        integrationTier: selectedImpl?.integrationTier ?? 1,
        privilegePathway: selectedPrivilegePathway,
        requiredAuthority: selectedImpl?.requiredAuthority ?? fallbackOp.requiredPrivilege,
        transportProtocol: instructions[0]?.transportProtocol ?? 'none',
        resourceKey,
        requiresExplicitApproval: fallbackOp.riskTier !== 'standard' || fallbackOp.constraints.mutatesDeviceState,
      },
      instructions,
      dependencies: selectedImpl?.requiredDependencies ?? [],
      prerequisitesEvaluation,
      authorizationCheck: {
        sdimLifecycleState,
        sdimAllowed,
        dacpRevoked,
        securityPermissionsChecked: true,
        missingPermissions,
        privilegePathwayAuthorized,
        authorized,
        reason: authorized
          ? 'SDIM, DACP, SecurityEngine, and privilege-pathway checks passed.'
          : blockingReasons[0] ?? 'Authorisation requirements not satisfied.',
      },
      resourceArbitrationPreview: {
        resourceKey,
        currentlyFenced: fenced,
        currentlyContended: activeLeases.length > 0 && policy?.accessPolicy !== 'shared',
        activeLeaseCount: activeLeases.length,
        queuedWaiters: waiters.length,
        advisoryPolicy: policy?.accessPolicy ?? 'serialized',
      },
      compatibilityValidation: {
        valid: false,
        irVersionChecked: UOIC_IR_VERSION,
        checkedAt: compiledAt,
        errors: [],
        warnings: [],
      },
      alternativePathways,
      expectedOutcomes: fallbackOp.expectedOutcomes,
      verificationRequirements: {
        ...fallbackOp.verificationSpec,
        verificationMethod: selectedImpl?.verificationMethod ?? 'Generic output schema verification',
      },
      executable: false,
      blockingReasons: Array.from(new Set(blockingReasons)),
    };

    ir.compatibilityValidation = this.validateIR(ir);
    if (!ir.compatibilityValidation.valid) {
      ir.blockingReasons = Array.from(
        new Set([...ir.blockingReasons, ...ir.compatibilityValidation.errors])
      );
    }

    ir.executable =
      ir.compatibilityValidation.valid &&
      ir.authorizationCheck.authorized &&
      ir.blockingReasons.length === 0 &&
      ir.selectedTarget.capabilityState !== 'DECLARED' &&
      ir.selectedTarget.capabilityState !== 'DISCOVERED' &&
      ir.selectedTarget.capabilityState !== 'UNAVAILABLE';

    return ir;
  }

  /**
   * Independently testable UOIC-IR v1.0 structural, version, schema, and compatibility validator.
   */
  validateIR(ir: UoicCompiledIR): UoicIRValidationReport {
    const errors: string[] = [];
    const warnings: string[] = [];

    if (!ir || typeof ir !== 'object') {
      return {
        valid: false,
        irVersionChecked: UOIC_IR_VERSION,
        checkedAt: new Date().toISOString(),
        errors: ['UOIC-IR object is missing or malformed.'],
        warnings: [],
      };
    }

    if (ir.irVersion !== UOIC_IR_VERSION) {
      errors.push(`Unsupported UOIC-IR version "${String(ir.irVersion)}" (expected "${UOIC_IR_VERSION}").`);
    }
    if (!ir.irId || !ir.intentHashSha256) {
      errors.push('UOIC-IR missing irId or intentHashSha256.');
    }
    if (!ir.genericOperation || !this.deps.catalogue.getGenericOperation(ir.genericOperation.operationKey)) {
      errors.push(`UOIC-IR references unknown Layer A operation "${ir.genericOperation?.operationKey ?? 'missing'}".`);
    }
    if (!ir.selectedImplementation) {
      errors.push('UOIC-IR has no resolved Layer B manufacturer-specific implementation.');
    } else {
      if (
        ir.selectedImplementation.compatibilityStatus === 'unsupported' ||
        ir.selectedImplementation.compatibilityStatus === 'reference_only'
      ) {
        errors.push(
          `Selected Layer B implementation "${ir.selectedImplementation.implementationId}" has non-executable compatibility status "${ir.selectedImplementation.compatibilityStatus}".`
        );
      }
      if (ir.selectedImplementation.operationKey !== ir.genericOperation?.operationKey) {
        errors.push('Layer B implementation operationKey does not match Layer A genericOperation.');
      }
    }

    if (!Array.isArray(ir.instructions) || ir.instructions.length === 0) {
      errors.push('UOIC-IR contains zero compiled device instructions.');
    } else {
      for (const inst of ir.instructions) {
        if (!inst.instructionId || !inst.actionIdentifier || inst.timeoutMs <= 0) {
          errors.push(`Instruction "${inst.instructionId || 'unnamed'}" is malformed or has invalid timeout.`);
        }
      }
    }

    if (ir.selectedImplementation) {
      const schemaCheck = validateParametersAgainstSchema(
        ir.normalizedIntent.parameters,
        ir.selectedImplementation.inputSchema
      );
      errors.push(...schemaCheck.errors);
    }

    if (ir.resourceArbitrationPreview?.currentlyContended) {
      warnings.push(
        `Resource "${ir.resourceArbitrationPreview.resourceKey}" currently has ${ir.resourceArbitrationPreview.activeLeaseCount} active lease(s); URAL arbitration will serialize or reject contention.`
      );
    }

    return {
      valid: errors.length === 0,
      irVersionChecked: UOIC_IR_VERSION,
      checkedAt: new Date().toISOString(),
      errors,
      warnings,
    };
  }
}
