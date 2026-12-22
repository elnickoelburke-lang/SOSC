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
import type { UniversalDeviceDiscoveryEngine } from '../udide/orchestrator.js';
import { UniversalOperationCatalogue } from './catalogue.js';
import {
  CompatibilityProfileManager,
  mapNodeArchToSupported,
  TranslationBlockCache,
} from './runtime-compat.js';
import { buildAndOptimizeSsaProgram, validateSsaProgram } from './ssa-ir.js';
import { TranslationBackendRegistry } from './translation-backends.js';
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
  return mapNodeArchToSupported(process.arch);
}

export const PRIVILEGE_RANK: Record<string, number> = {
  standard_user_or_app: 0,
  android_adb_shell: 1,
  linux_sudo: 2,
  android_device_owner: 2,
  android_knox_sdk: 3,
  android_system_app: 3,
  android_native_service: 4,
  linux_root: 5,
  android_root: 5,
};

export function getPrivilegeRank(priv: string | undefined): number {
  if (!priv) return 0;
  return PRIVILEGE_RANK[priv] ?? 5;
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function validateSingleValue(
  val: unknown,
  field: Omit<OperationParameterField, 'name' | 'required'>,
  path: string,
  errors: string[]
): unknown {
  if (field.type === 'number') {
    if (typeof val === 'boolean' || typeof val === 'object' || val === null) {
      errors.push(`Parameter "${path}" must be a finite number (received ${Array.isArray(val) ? 'array' : typeof val}).`);
      return val;
    }
    if (typeof val === 'string' && !/^\s*-?\d+(\.\d+)?\s*$/.test(val)) {
      errors.push(`Parameter "${path}" must be a finite number (received malformed string "${val}").`);
      return val;
    }
    const num = typeof val === 'number' ? val : Number(val);
    if (!Number.isFinite(num)) {
      errors.push(`Parameter "${path}" must be a finite number.`);
      return val;
    }
    if (field.min !== undefined && num < field.min) {
      errors.push(`Parameter "${path}" (${num}) is below minimum ${field.min}.`);
    }
    if (field.max !== undefined && num > field.max) {
      errors.push(`Parameter "${path}" (${num}) exceeds maximum ${field.max}.`);
    }
    if (field.allowedValues && field.allowedValues.length > 0 && !field.allowedValues.includes(num)) {
      errors.push(
        `Parameter "${path}" value "${String(num)}" is not in allowed set [${field.allowedValues.join(', ')}].`
      );
    }
    return num;
  }

  if (field.type === 'boolean') {
    if (typeof val === 'boolean') {
      return val;
    }
    if (typeof val === 'string') {
      const lowered = val.trim().toLowerCase();
      if (lowered === 'true') return true;
      if (lowered === 'false') return false;
      errors.push(
        `Parameter "${path}" must be a boolean (received malformed string "${val}"; only true/false are accepted).`
      );
      return val;
    }
    errors.push(`Parameter "${path}" must be a boolean (received ${Array.isArray(val) ? 'array' : typeof val}).`);
    return val;
  }

  if (field.type === 'string') {
    if (typeof val !== 'string') {
      errors.push(`Parameter "${path}" must be a string (received ${Array.isArray(val) ? 'array' : typeof val}).`);
      return val;
    }
    if (field.minLength !== undefined && val.length < field.minLength) {
      errors.push(`Parameter "${path}" length (${val.length}) is below minimum length ${field.minLength}.`);
    }
    if (field.maxLength !== undefined && val.length > field.maxLength) {
      errors.push(`Parameter "${path}" length (${val.length}) exceeds maximum length ${field.maxLength}.`);
    }
    if (field.allowedValues && field.allowedValues.length > 0 && !field.allowedValues.includes(val)) {
      errors.push(
        `Parameter "${path}" value "${val}" is not in allowed set [${field.allowedValues.join(', ')}].`
      );
    }
    return val;
  }

  if (field.type === 'object') {
    if (!isPlainObject(val)) {
      errors.push(`Parameter "${path}" must be a JSON object (received ${Array.isArray(val) ? 'array' : typeof val}).`);
      return val;
    }
    if (field.properties && field.properties.length > 0) {
      const nested = validateParametersAgainstSchema(
        val,
        field.properties,
        {
          allowAdditionalProperties: field.allowAdditionalProperties,
          pathPrefix: `${path}.`,
        }
      );
      errors.push(...nested.errors);
      return nested.normalized;
    }
    if (field.allowAdditionalProperties === false && Object.keys(val).length > 0) {
      errors.push(`Parameter "${path}" prohibits unexpected properties: [${Object.keys(val).join(', ')}].`);
    }
    return { ...val };
  }

  if (field.type === 'array') {
    if (!Array.isArray(val)) {
      errors.push(`Parameter "${path}" must be an array (received ${typeof val}).`);
      return val;
    }
    if (field.minItems !== undefined && val.length < field.minItems) {
      errors.push(`Parameter "${path}" must contain at least ${field.minItems} item(s) (received ${val.length}).`);
    }
    if (field.maxItems !== undefined && val.length > field.maxItems) {
      errors.push(`Parameter "${path}" must contain at most ${field.maxItems} item(s) (received ${val.length}).`);
    }
    if (field.items) {
      return val.map((item, idx) => validateSingleValue(item, field.items!, `${path}[${idx}]`, errors));
    }
    return [...val];
  }

  return val;
}

export function validateParametersAgainstSchema(
  params: Record<string, unknown>,
  schema: OperationParameterField[],
  options?: { allowAdditionalProperties?: boolean; pathPrefix?: string }
): { normalized: Record<string, unknown>; errors: string[] } {
  const normalized: Record<string, unknown> = { ...params };
  const errors: string[] = [];
  const prefix = options?.pathPrefix ?? '';
  const declaredNames = new Set(schema.map((f) => f.name));

  if (options?.allowAdditionalProperties === false) {
    for (const key of Object.keys(params)) {
      if (!declaredNames.has(key)) {
        errors.push(`Unexpected parameter "${prefix}${key}" is prohibited by the operation schema.`);
      }
    }
  }

  for (const field of schema) {
    const path = `${prefix}${field.name}`;
    let val = normalized[field.name];
    const isEmptyStringForRequired = field.type !== 'string' && val === '';
    if (val === undefined || val === null || isEmptyStringForRequired) {
      if (field.defaultValue !== undefined) {
        val =
          typeof field.defaultValue === 'object' && field.defaultValue !== null
            ? JSON.parse(JSON.stringify(field.defaultValue))
            : field.defaultValue;
        normalized[field.name] = val;
      } else if (field.required) {
        errors.push(`Missing required input parameter "${path}" (${field.type}).`);
        continue;
      } else {
        continue;
      }
    }

    if (field.type === 'string' && val === '' && field.required && (field.minLength === undefined || field.minLength > 0)) {
      if (field.defaultValue !== undefined) {
        val = field.defaultValue;
        normalized[field.name] = val;
      } else {
        errors.push(`Missing required input parameter "${path}" (string).`);
        continue;
      }
    }

    normalized[field.name] = validateSingleValue(val, field, path, errors);
  }

  return { normalized, errors };
}

/**
 * Canonical SHA-256 integrity seal covering all security-critical and execution-relevant fields of a compiled UOIC-IR.
 * Excludes volatile runtime previews (resourceArbitrationPreview, compatibilityValidation) so cached Dynablocks
 * remain cryptographically valid when arbitration previews refresh, while any tampering to intent, permissions,
 * approval requirements, privilege authority, instructions, target, or SSA program is detected immediately.
 */
export function computeUoicIrIntegritySha256(ir: UoicCompiledIR): string {
  const canonicalPayload = {
    irId: ir.irId,
    irVersion: ir.irVersion,
    compiledAt: ir.compiledAt,
    intentHashSha256: ir.intentHashSha256,
    normalizedIntent: ir.normalizedIntent,
    genericOperation: {
      operationKey: ir.genericOperation?.operationKey,
      genericCapabilityId: ir.genericOperation?.genericCapabilityId,
      requiredPrivilege: ir.genericOperation?.requiredPrivilege,
      riskTier: ir.genericOperation?.riskTier,
      constraints: ir.genericOperation?.constraints,
      version: ir.genericOperation?.version,
    },
    selectedTarget: ir.selectedTarget,
    selectedImplementationId: ir.selectedImplementation?.implementationId ?? null,
    executionPathway: ir.executionPathway,
    instructions: ir.instructions,
    authorizationCheck: ir.authorizationCheck,
    verificationRequirements: ir.verificationRequirements,
    executable: ir.executable,
    blockingReasons: ir.blockingReasons,
    ssaProgramHashSha256: ir.ssaProgram?.programHashSha256 ?? null,
  };
  return crypto.createHash('sha256').update(JSON.stringify(canonicalPayload)).digest('hex');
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
  private udide?: UniversalDeviceDiscoveryEngine;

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
      backends?: TranslationBackendRegistry;
      profiles?: CompatibilityProfileManager;
      cache?: TranslationBlockCache;
    }
  ) {}

  setUdide(udide: UniversalDeviceDiscoveryEngine): void {
    this.udide = udide;
  }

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
      const allOps = [...this.deps.catalogue.listGenericOperations()].sort((a, b) =>
        a.operationKey.localeCompare(b.operationKey)
      );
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

    if (req.parameters !== undefined && !isPlainObject(req.parameters)) {
      parseErrors.push('Operation parameters must be a plain JSON object.');
    }
    const rawParams = isPlainObject(req.parameters) ? { ...req.parameters } : {};
    let normalizedParams = rawParams;
    if (op) {
      const validated = validateParametersAgainstSchema(rawParams, op.inputSchema, {
        allowAdditionalProperties: op.allowAdditionalProperties,
      });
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

    evaluatedCandidates.sort(
      (a, b) => b.score - a.score || a.impl.implementationId.localeCompare(b.impl.implementationId)
    );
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

    // Enforce Layer A security floor: Layer B implementations can NEVER downgrade generic privilege requirements
    let effectiveRequiredAuthority = selectedImpl?.requiredAuthority ?? fallbackOp.requiredPrivilege;
    if (
      selectedImpl &&
      getPrivilegeRank(selectedImpl.requiredAuthority) < getPrivilegeRank(fallbackOp.requiredPrivilege)
    ) {
      effectiveRequiredAuthority = fallbackOp.requiredPrivilege;
      blockingReasons.push(
        `Security policy violation: Layer B implementation "${selectedImpl.implementationId}" declares privilege "${selectedImpl.requiredAuthority}", below Layer A generic floor "${fallbackOp.requiredPrivilege}".`
      );
    }

    let selectedPrivilegePathway = undefined;
    let privilegePathwayAuthorized = true;
    if (
      selectedImpl &&
      (selectedImpl.executionMethod === 'privilege_pathway_command' ||
        effectiveRequiredAuthority !== 'standard_user_or_app') &&
      this.deps.privilegeRouter
    ) {
      const targetPlatform: 'linux' | 'android' = effectiveRequiredAuthority.startsWith('android_')
        ? 'android'
        : 'linux';
      const androidCtx = udcrDevice
        ? this.deps.privilegeRouter.deriveAndroidContextFromUdcr(udcrDevice)
        : undefined;
      const res = await this.deps.privilegeRouter.resolveExecutionPathway({
        actionId: selectedImpl.implementationId,
        requiredPrivilege: effectiveRequiredAuthority,
        targetPlatform,
        targetDeviceId: udcrDevice?.deviceId,
        androidContext: androidCtx,
      });
      privilegePathwayAuthorized = res.authorizedPathwayFound;
      selectedPrivilegePathway = res.selectedPathway;
      if (!res.authorizedPathwayFound) {
        const msg = res.missingPrerequisites[0] ?? `Required authority "${effectiveRequiredAuthority}" unavailable.`;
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

    const resolvedProfile =
      this.deps.profiles?.resolveFor({
        targetArch: hostArch,
        targetDeviceId: udcrDevice?.deviceId ?? normalized.targetDeviceId,
        targetSystemId: brainTargetSystemId ?? normalized.targetSystemId,
        operationKey: fallbackOp.operationKey,
      }) ?? new CompatibilityProfileManager().resolveFor({
        targetArch: hostArch,
        operationKey: fallbackOp.operationKey,
      });

    const backendRegistry = this.deps.backends ?? new TranslationBackendRegistry();
    const translationBackendPlan = backendRegistry.selectBackendPlan({
      genericOp: fallbackOp,
      selectedImpl,
      mode: normalized.mode,
      profile: resolvedProfile,
      explicitOverride: req.preferredBackend,
    });

    // Compute live authorization & constraint scope hash so cached dynablocks never outlive permission, SDIM/DACP, or stricter requirement state
    const authScopeHash = crypto
      .createHash('sha256')
      .update(
        JSON.stringify({
          sdimLifecycleState,
          dacpRevoked,
          authorized,
          missingPermissions,
          privilegePathwayAuthorized,
          capabilityState: selectedEval?.state ?? 'DECLARED',
          requireHardwareVerified: normalized.requireHardwareVerified,
          blockingCount: blockingReasons.length,
        })
      )
      .digest('hex')
      .slice(0, 16);

    const dynablockKey = TranslationBlockCache.computeBlockKey({
      operationKey: fallbackOp.operationKey,
      implementationId: selectedImpl?.implementationId ?? 'unresolved',
      backendId: translationBackendPlan.selectedBackendId,
      targetArch: hostArch,
      targetDeviceId: udcrDevice?.deviceId,
      targetSystemId: brainTargetSystemId,
      profileId: resolvedProfile.resolvedProfileId,
      profileVersionHash: resolvedProfile.versionHash,
      actorId: normalized.actorId,
      parameters: normalized.parameters,
    });

    const backendDesc = backendRegistry.getBackend(translationBackendPlan.selectedBackendId);
    const cacheEligible =
      Boolean(this.deps.cache) &&
      resolvedProfile.enableDynablockCache &&
      !req.bypassTranslationCache &&
      Boolean(backendDesc?.supportsCaching) &&
      authorized &&
      !dacpRevoked &&
      sdimAllowed &&
      blockingReasons.length === 0;

    if (cacheEligible && this.deps.cache) {
      const cached = this.deps.cache.get(dynablockKey);
      if (cached && cached.authScopeHash === authScopeHash && cached.ir.executable) {
        // Return cached compiled block with fresh non-mutating URAL preview
        return {
          ...cached.ir,
          resourceArbitrationPreview: {
            resourceKey,
            currentlyFenced: fenced,
            currentlyContended: activeLeases.length > 0 && policy?.accessPolicy !== 'shared',
            activeLeaseCount: activeLeases.length,
            queuedWaiters: waiters.length,
            advisoryPolicy: policy?.accessPolicy ?? 'serialized',
          },
        };
      }
    }

    const ir: UoicCompiledIR = {
      irId,
      irVersion: UOIC_IR_VERSION,
      compiledAt,
      intentHashSha256,
      irIntegritySha256: '',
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
        requiredAuthority: effectiveRequiredAuthority,
        transportProtocol: instructions[0]?.transportProtocol ?? 'none',
        resourceKey,
        requiresExplicitApproval:
          fallbackOp.riskTier !== 'standard' ||
          fallbackOp.constraints.mutatesDeviceState ||
          Boolean(fallbackOp.constraints.requiresPhysicalTargetLock),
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
      translationBackend: translationBackendPlan,
      appliedCompatibilityProfile: resolvedProfile,
    };

    // Advisory pre-operation consultation of UTKI + Persistent Operational Memory (never grants authority or weakens security)
    if (this.udide) {
      const deviceRef =
        udcrDevice?.deviceId ??
        brainTargetSystemId ??
        normalized.targetDeviceId ??
        normalized.targetSystemId ??
        brainTargetNodeId;
      const consult = this.udide.consultKnowledgeForDevice({
        deviceRef,
        manufacturer: udcrDevice?.manufacturer ?? selectedImpl?.manufacturerName,
        model: udcrDevice?.model ?? selectedImpl?.supportedModels[0],
        usbVendorId: udcrDevice?.hardwareIdentifiers.usbVendorIdHex,
      });
      const advisoryNotes = [...consult.advisoryNextSteps];
      if (consult.revisionDriftDetected) {
        advisoryNotes.push(
          consult.revisionDriftNote ??
            'Hardware or firmware revision drift detected relative to prior indexed records; revalidate before execution.'
        );
      }
      if (consult.disputedOrOutdatedClaims.length > 0) {
        advisoryNotes.push(`${consult.disputedOrOutdatedClaims.length} disputed or outdated knowledge claim(s) exist for this device.`);
      }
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
      ir.knowledgeGuidance = {
        consulted: true,
        matchedEntityId: consult.matchedEntity?.entityId,
        matchedEntityName: consult.matchedEntity?.name,
        matchedEntityState: consult.matchedEntity?.evidenceState,
        priorSuccessCount: consult.priorOperations.succeededCount,
        priorFailureCount: consult.priorOperations.failedCount,
        revisionDriftDetected: consult.revisionDriftDetected,
        disputedClaimCount: consult.disputedOrOutdatedClaims.length,
        recommendedMethods,
        advisoryNotes,
        grantsAuthority: false,
      };
    }

    const preExecutable =
      ir.authorizationCheck.authorized &&
      ir.blockingReasons.length === 0 &&
      ir.selectedTarget.capabilityState !== 'DECLARED' &&
      ir.selectedTarget.capabilityState !== 'DISCOVERED' &&
      ir.selectedTarget.capabilityState !== 'UNAVAILABLE';

    // FEX-inspired typed SSA IR generation, multi-pass optimization, and independent validation
    const { program: ssaProgram, validation: ssaValidation } = buildAndOptimizeSsaProgram({
      intent: normalized,
      genericOp: fallbackOp,
      selectedImpl,
      targetArch: hostArch,
      resourceKey,
      executable: preExecutable,
      blockingReason: ir.blockingReasons[0],
      profile: resolvedProfile,
    });
    ir.ssaProgram = ssaProgram;
    ir.ssaValidation = ssaValidation;

    ir.compatibilityValidation = this.validateIR(ir, { skipIntegritySealCheck: true });
    if (ir.knowledgeGuidance) {
      if (ir.knowledgeGuidance.revisionDriftDetected) {
        ir.compatibilityValidation.warnings.push(
          'Persisted knowledge detected hardware/firmware revision drift — revalidate capability compatibility before mutating operations.'
        );
      }
      if (ir.knowledgeGuidance.disputedClaimCount > 0) {
        ir.compatibilityValidation.warnings.push(
          `Persisted knowledge contains ${ir.knowledgeGuidance.disputedClaimCount} disputed/conflicting technical claim(s) for this target.`
        );
      }
      if (ir.knowledgeGuidance.priorFailureCount > 0 && ir.knowledgeGuidance.priorSuccessCount === 0) {
        ir.compatibilityValidation.warnings.push(
          `Operational memory shows ${ir.knowledgeGuidance.priorFailureCount} prior failure(s) with 0 verified successes for this target/operation.`
        );
      }
    }
    if (!ir.compatibilityValidation.valid) {
      ir.blockingReasons = Array.from(
        new Set([...ir.blockingReasons, ...ir.compatibilityValidation.errors])
      );
    }

    ir.executable =
      ir.compatibilityValidation.valid &&
      ssaValidation.valid &&
      preExecutable &&
      ir.blockingReasons.length === 0;

    // Seal final compiled IR with cryptographic SHA-256 digest
    ir.irIntegritySha256 = computeUoicIrIntegritySha256(ir);

    if (cacheEligible && ir.executable && this.deps.cache) {
      this.deps.cache.put({
        blockKey: dynablockKey,
        ir,
        backendId: translationBackendPlan.selectedBackendId,
        profileId: resolvedProfile.resolvedProfileId,
        profileVersion: 1,
        authScopeHash,
      });
    }

    return ir;
  }

  /**
   * Independently testable UOIC-IR v1.0 structural, version, schema, security-floor, and cryptographic integrity validator.
   */
  validateIR(ir: UoicCompiledIR, opts?: { skipIntegritySealCheck?: boolean }): UoicIRValidationReport {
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

    // Recompute intent hash to catch post-compile tampering of normalizedIntent
    if (ir.normalizedIntent && ir.intentHashSha256) {
      const recomputedIntentHash = crypto
        .createHash('sha256')
        .update(JSON.stringify(ir.normalizedIntent))
        .digest('hex');
      if (recomputedIntentHash !== ir.intentHashSha256) {
        errors.push('UOIC-IR intentHashSha256 mismatch — normalizedIntent appears tampered.');
      }
    }

    // Verify full-IR cryptographic integrity seal unless called internally prior to final sealing
    if (!opts?.skipIntegritySealCheck) {
      if (!ir.irIntegritySha256 || typeof ir.irIntegritySha256 !== 'string' || ir.irIntegritySha256.length !== 64) {
        errors.push('UOIC-IR missing valid irIntegritySha256 cryptographic seal.');
      } else {
        const expectedSeal = computeUoicIrIntegritySha256(ir);
        const actualBuf = Buffer.from(ir.irIntegritySha256, 'utf8');
        const expectedBuf = Buffer.from(expectedSeal, 'utf8');
        const sealMatch =
          actualBuf.length === expectedBuf.length && crypto.timingSafeEqual(actualBuf, expectedBuf);
        if (!sealMatch) {
          errors.push('UOIC-IR cryptographic integrity seal mismatch — IR appears manipulated or corrupted.');
        }
      }
    }

    const canonicalGenericOp = ir.genericOperation
      ? this.deps.catalogue.getGenericOperation(ir.genericOperation.operationKey)
      : undefined;
    if (!ir.genericOperation || !canonicalGenericOp) {
      errors.push(`UOIC-IR references unknown Layer A operation "${ir.genericOperation?.operationKey ?? 'missing'}".`);
    } else {
      // Layer A canonical security floor verification (immune to tampering of ir.genericOperation)
      const expectedExplicitApproval =
        canonicalGenericOp.riskTier !== 'standard' ||
        canonicalGenericOp.constraints.mutatesDeviceState ||
        Boolean(canonicalGenericOp.constraints.requiresPhysicalTargetLock);
      if (expectedExplicitApproval && !ir.executionPathway?.requiresExplicitApproval) {
        errors.push(
          `Security policy violation: operation "${canonicalGenericOp.operationKey}" requires explicit approval, but IR cleared requiresExplicitApproval.`
        );
      }
      if (
        getPrivilegeRank(ir.executionPathway?.requiredAuthority) <
        getPrivilegeRank(canonicalGenericOp.requiredPrivilege)
      ) {
        errors.push(
          `Security policy violation: IR requiredAuthority "${ir.executionPathway?.requiredAuthority}" is below Layer A floor "${canonicalGenericOp.requiredPrivilege}".`
        );
      }
      if (
        canonicalGenericOp.constraints.requiresPhysicalTargetLock &&
        !ir.genericOperation.constraints?.requiresPhysicalTargetLock
      ) {
        errors.push(
          `Security policy violation: operation "${canonicalGenericOp.operationKey}" mandates physical target lock, which was stripped from IR.`
        );
      }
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
      if (
        canonicalGenericOp &&
        getPrivilegeRank(ir.selectedImplementation.requiredAuthority) <
          getPrivilegeRank(canonicalGenericOp.requiredPrivilege)
      ) {
        errors.push(
          `Security policy violation: Layer B implementation "${ir.selectedImplementation.implementationId}" cannot downgrade Layer A privilege floor "${canonicalGenericOp.requiredPrivilege}".`
        );
      }
      const canonicalImpl = this.deps.catalogue.getManufacturerImplementation(
        ir.selectedImplementation.implementationId
      );
      if (canonicalImpl) {
        if (ir.executionPathway && ir.executionPathway.integrationTier < canonicalImpl.integrationTier) {
          errors.push(
            `Security policy violation: IR integrationTier (${ir.executionPathway.integrationTier}) tampered below canonical Tier ${canonicalImpl.integrationTier}.`
          );
        }
        if (
          canonicalImpl.compatibilityStatus === 'unsupported' ||
          canonicalImpl.compatibilityStatus === 'reference_only'
        ) {
          errors.push(
            `Canonical Layer B implementation "${canonicalImpl.implementationId}" is "${canonicalImpl.compatibilityStatus}" and cannot be promoted.`
          );
        }
      }
    }

    // Detect tampered executable flag against non-executable lifecycle states or unauthorized checks
    if (!opts?.skipIntegritySealCheck && ir.executable) {
      if (!ir.authorizationCheck?.authorized) {
        errors.push('UOIC-IR marked executable=true despite authorizationCheck.authorized=false.');
      }
      if (
        ir.selectedTarget?.capabilityState === 'DECLARED' ||
        ir.selectedTarget?.capabilityState === 'DISCOVERED' ||
        ir.selectedTarget?.capabilityState === 'UNAVAILABLE'
      ) {
        errors.push(
          `UOIC-IR marked executable=true for non-executable capability state "${ir.selectedTarget.capabilityState}".`
        );
      }
      if (Array.isArray(ir.blockingReasons) && ir.blockingReasons.length > 0) {
        errors.push('UOIC-IR marked executable=true while blockingReasons is non-empty.');
      }
    }

    if (!Array.isArray(ir.instructions) || ir.instructions.length === 0) {
      errors.push('UOIC-IR contains zero compiled device instructions.');
    } else {
      for (const inst of ir.instructions) {
        if (!inst.instructionId || !inst.actionIdentifier || inst.timeoutMs <= 0) {
          errors.push(`Instruction "${inst.instructionId || 'unnamed'}" is malformed or has invalid timeout.`);
        }
        if (canonicalGenericOp && inst.timeoutMs > canonicalGenericOp.constraints.maxExecutionTimeoutMs) {
          errors.push(
            `Instruction "${inst.instructionId}" timeoutMs (${inst.timeoutMs}) exceeds Layer A maximum (${canonicalGenericOp.constraints.maxExecutionTimeoutMs}).`
          );
        }
      }
    }

    if (canonicalGenericOp && ir.normalizedIntent) {
      const genericSchemaCheck = validateParametersAgainstSchema(
        ir.normalizedIntent.parameters ?? {},
        canonicalGenericOp.inputSchema,
        { allowAdditionalProperties: canonicalGenericOp.allowAdditionalProperties }
      );
      errors.push(...genericSchemaCheck.errors);
    }

    if (ir.selectedImplementation && ir.normalizedIntent) {
      const implSchemaCheck = validateParametersAgainstSchema(
        ir.normalizedIntent.parameters ?? {},
        ir.selectedImplementation.inputSchema,
        {
          allowAdditionalProperties:
            ir.selectedImplementation.allowAdditionalProperties ??
            canonicalGenericOp?.allowAdditionalProperties,
        }
      );
      errors.push(...implSchemaCheck.errors);
    }

    if (ir.ssaProgram) {
      const ssaCheck = validateSsaProgram(ir.ssaProgram);
      if (!ssaCheck.valid) {
        errors.push(...ssaCheck.errors.map((e) => `SSA-IR: ${e}`));
      }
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

  /**
   * Stage 1 (UOIC Multi-Step Plan Compiler):
   * Translates a multi-task objective into a validated, machine-readable execution DAG
   * with explicit task dependencies, parallelizable execution waves, required capabilities,
   * permissions, resource constraints, alternatives, and completion criteria.
   * Strictly produces plans — NEVER independently authorizes or executes tasks.
   */
  async compileMultiStepPlan(request: UoicMultiStepPlanRequest): Promise<UoicMultiStepPlan> {
    const planId = `uoic_plan_${crypto.randomBytes(6).toString('hex')}`;
    const compiledAt = new Date().toISOString();
    const validationErrors: string[] = [];
    const warnings: string[] = [];

    if (!request.intendedOutcome?.trim()) {
      validationErrors.push('Multi-step plan requires a non-empty intendedOutcome.');
    }
    if (!Array.isArray(request.tasks) || request.tasks.length === 0) {
      validationErrors.push('Multi-step plan requires at least one task.');
    }

    const taskIds = new Set<string>();
    for (const t of request.tasks ?? []) {
      if (!t.taskId?.trim()) {
        validationErrors.push('Every task in a multi-step plan must have a non-empty taskId.');
      } else if (taskIds.has(t.taskId)) {
        validationErrors.push(`Duplicate taskId "${t.taskId}" in multi-step plan.`);
      } else {
        taskIds.add(t.taskId);
      }
    }

    // Validate dependency references and compute topological parallel waves (Kahn's algorithm)
    const inDegree = new Map<string, number>();
    const dependents = new Map<string, string[]>();
    for (const t of request.tasks ?? []) {
      inDegree.set(t.taskId, 0);
      dependents.set(t.taskId, []);
    }
    for (const t of request.tasks ?? []) {
      for (const depId of t.dependsOn ?? []) {
        if (!taskIds.has(depId)) {
          validationErrors.push(`Task "${t.taskId}" depends on unknown task "${depId}".`);
        } else if (depId === t.taskId) {
          validationErrors.push(`Task "${t.taskId}" cannot depend on itself.`);
        } else {
          inDegree.set(t.taskId, (inDegree.get(t.taskId) ?? 0) + 1);
          dependents.get(depId)!.push(t.taskId);
        }
      }
    }

    const parallelWaves: string[][] = [];
    const remaining = new Map(inDegree);
    while (remaining.size > 0) {
      const ready = Array.from(remaining.entries())
        .filter(([, deg]) => deg === 0)
        .map(([id]) => id);
      if (ready.length === 0) {
        validationErrors.push(
          `Cyclic dependency detected among tasks: [${Array.from(remaining.keys()).join(', ')}].`
        );
        break;
      }
      parallelWaves.push(ready);
      for (const id of ready) {
        remaining.delete(id);
        for (const nextId of dependents.get(id) ?? []) {
          if (remaining.has(nextId)) {
            remaining.set(nextId, remaining.get(nextId)! - 1);
          }
        }
      }
    }

    // Compile & validate each individual task through the authoritative single-operation UOIC compiler
    const plannedTasks: UoicPlannedTask[] = [];
    for (const task of request.tasks ?? []) {
      const compiledIr = await this.compile({
        ...task.compileRequest,
        actorId: task.compileRequest.actorId || request.actorId,
      });
      const irValidation = this.validateIR(compiledIr);

      const taskBlockers = [...compiledIr.blockingReasons, ...irValidation.errors];
      if (!compiledIr.executable) {
        validationErrors.push(
          `Task "${task.taskId}" (${compiledIr.genericOperation.operationKey}) is not executable: ${taskBlockers.join(' | ') || 'unsupported operation or missing authorization'}`
        );
      }
      warnings.push(...irValidation.warnings.map((w) => `[${task.taskId}] ${w}`));

      const requiredPerms = Array.from(
        new Set([
          ...(compiledIr.selectedImplementation?.requiredPermissions ?? []),
          ...compiledIr.authorizationCheck.missingPermissions,
        ])
      );

      plannedTasks.push({
        taskId: task.taskId,
        title: task.title || compiledIr.genericOperation.title,
        dependsOn: [...(task.dependsOn ?? [])],
        repeatable: task.repeatable ?? compiledIr.genericOperation.constraints.idempotent,
        completionCriteria:
          task.completionCriteria && task.completionCriteria.length > 0
            ? [...task.completionCriteria]
            : compiledIr.verificationRequirements.requiredOutputFields.map(
                (f) => `Output must contain verified field "${f}".`
              ),
        requiredCapability: compiledIr.genericOperation.genericCapabilityId,
        requiredPermissions: requiredPerms,
        resourceConstraint: compiledIr.resourceArbitrationPreview
          ? {
              resourceKey: compiledIr.resourceArbitrationPreview.resourceKey,
              mode:
                compiledIr.genericOperation.constraints.mutatesDeviceState ||
                compiledIr.genericOperation.constraints.requiresPhysicalTargetLock
                  ? 'exclusive'
                  : 'shared',
              currentlyContended: compiledIr.resourceArbitrationPreview.currentlyContended,
            }
          : undefined,
        alternatives: compiledIr.alternativePathways,
        compiledIr,
        irValidation,
        executable: compiledIr.executable && irValidation.valid,
        blockingReasons: taskBlockers,
      });
    }

    const planCompletionCriteria =
      request.completionCriteria && request.completionCriteria.length > 0
        ? [...request.completionCriteria]
        : [
            `All ${plannedTasks.length} planned task(s) must complete in valid dependency order and pass output verification.`,
          ];

    return {
      planId,
      planVersion: UOIC_IR_VERSION,
      compiledAt,
      actorId: request.actorId,
      intendedOutcome: request.intendedOutcome.trim(),
      executed: false,
      grantsAuthority: false,
      valid: validationErrors.length === 0 && plannedTasks.length > 0,
      validationErrors,
      warnings,
      tasks: plannedTasks,
      parallelWaves,
      completionCriteria: planCompletionCriteria,
      replanHistory: [],
    };
  }

  /**
   * Replans a compiled multi-step UOIC plan when one or more target systems/devices become unavailable,
   * attempting eligible alternative targets without bypassing permissions or capabilities.
   */
  async replanMultiStepPlan(
    previousPlan: UoicMultiStepPlan,
    params: {
      unavailableSystemIds?: string[];
      unavailableDeviceIds?: string[];
      reason: string;
    }
  ): Promise<UoicMultiStepPlan> {
    const blockedSystems = new Set(params.unavailableSystemIds ?? []);
    const blockedDevices = new Set(params.unavailableDeviceIds ?? []);
    const replannedTasks: UoicMultiStepPlanRequest['tasks'] = [];
    const changedTaskIds: string[] = [];

    for (const task of previousPlan.tasks) {
      const targetSys = task.compiledIr.selectedTarget.systemId;
      const targetDev = task.compiledIr.selectedTarget.deviceId;
      const affected =
        (targetSys !== undefined && blockedSystems.has(targetSys)) ||
        (targetDev !== undefined && blockedDevices.has(targetDev));

      if (!affected) {
        replannedTasks.push({
          taskId: task.taskId,
          title: task.title,
          dependsOn: task.dependsOn,
          repeatable: task.repeatable,
          completionCriteria: task.completionCriteria,
          compileRequest: {
            operationKey: task.compiledIr.genericOperation.operationKey,
            actorId: previousPlan.actorId,
            targetSystemId: targetSys,
            targetDeviceId: targetDev,
            parameters: task.compiledIr.normalizedIntent.parameters,
          },
        });
        continue;
      }

      changedTaskIds.push(task.taskId);
      // Look for an eligible non-blocked registered system offering the same USIC capability
      const usicCapId = task.compiledIr.selectedImplementation?.targetMapping.usicCapabilityId;
      const alternateSystem = usicCapId
        ? this.deps.registry
            .searchSystems({ capabilityId: usicCapId, includeExpired: false })
            .find((s) => s.connected && !blockedSystems.has(s.systemId))
        : undefined;

      const alternateImpl = task.alternatives.find(
        (a) =>
          a.availableNow &&
          a.implementationId !== task.compiledIr.selectedImplementation?.implementationId
      );

      replannedTasks.push({
        taskId: task.taskId,
        title: task.title,
        dependsOn: task.dependsOn,
        repeatable: task.repeatable,
        completionCriteria: task.completionCriteria,
        compileRequest: {
          operationKey: task.compiledIr.genericOperation.operationKey,
          actorId: previousPlan.actorId,
          targetSystemId: alternateSystem?.systemId,
          preferredManufacturerId: alternateImpl ? undefined : undefined,
          parameters: task.compiledIr.normalizedIntent.parameters,
        },
      });
    }

    const nextPlan = await this.compileMultiStepPlan({
      actorId: previousPlan.actorId,
      intendedOutcome: previousPlan.intendedOutcome,
      completionCriteria: previousPlan.completionCriteria,
      tasks: replannedTasks,
    });

    // If an affected task still fell back onto an explicitly unavailable system/device, fail closed
    for (const task of nextPlan.tasks) {
      const sys = task.compiledIr.selectedTarget.systemId;
      const dev = task.compiledIr.selectedTarget.deviceId;
      if ((sys && blockedSystems.has(sys)) || (dev && blockedDevices.has(dev))) {
        task.executable = false;
        const msg = `Task "${task.taskId}" has no available alternate target after "${sys ?? dev}" became unavailable.`;
        task.blockingReasons.push(msg);
        nextPlan.validationErrors.push(msg);
        nextPlan.valid = false;
      }
    }

    nextPlan.replanHistory = [
      ...previousPlan.replanHistory,
      {
        replannedAt: new Date().toISOString(),
        previousPlanId: previousPlan.planId,
        reason: params.reason,
        affectedTaskIds: changedTaskIds,
        succeeded: nextPlan.valid,
      },
    ];

    return nextPlan;
  }
}

export interface UoicMultiStepPlanRequest {
  actorId: string;
  intendedOutcome: string;
  completionCriteria?: string[];
  tasks: Array<{
    taskId: string;
    title?: string;
    dependsOn?: string[];
    repeatable?: boolean;
    completionCriteria?: string[];
    compileRequest: UoicCompileRequest;
  }>;
}

export interface UoicPlannedTask {
  taskId: string;
  title: string;
  dependsOn: string[];
  repeatable: boolean;
  completionCriteria: string[];
  requiredCapability: string;
  requiredPermissions: string[];
  resourceConstraint?: {
    resourceKey: string;
    mode: 'shared' | 'exclusive';
    currentlyContended: boolean;
  };
  alternatives: UoicAlternativePathway[];
  compiledIr: UoicCompiledIR;
  irValidation: UoicIRValidationReport;
  executable: boolean;
  blockingReasons: string[];
}

export interface UoicMultiStepPlan {
  planId: string;
  planVersion: string;
  compiledAt: string;
  actorId: string;
  intendedOutcome: string;
  executed: false;
  grantsAuthority: false;
  valid: boolean;
  validationErrors: string[];
  warnings: string[];
  tasks: UoicPlannedTask[];
  parallelWaves: string[][];
  completionCriteria: string[];
  replanHistory: Array<{
    replannedAt: string;
    previousPlanId: string;
    reason: string;
    affectedTaskIds: string[];
    succeeded: boolean;
  }>;
}

