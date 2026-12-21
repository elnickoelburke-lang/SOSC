import type { DeviceInterfaceKind } from '../discovery/types.js';
import type { ExecutionPathwayId, RequiredPrivilegeMechanism } from '../eac/privilege-router.js';

export const UOIC_IR_VERSION = '1.0.0';
export const UECL_SPEC_VERSION = '1.0.0';
export const ARE_SPEC_VERSION = '1.0.0';

/**
 * Six-state capability & operation lifecycle taxonomy.
 * Architectural invariant: DECLARED or DISCOVERED alone NEVER makes an operation executable.
 */
export type OperationCapabilityState =
  | 'DECLARED'
  | 'DISCOVERED'
  | 'AVAILABLE'
  | 'VERIFIED'
  | 'AUTHORISED'
  | 'UNAVAILABLE';

/**
 * Strict ground-truth provenance distinguishing simulated validation from real hardware.
 */
export type HardwareProvenanceLevel =
  | 'simulated'
  | 'declared'
  | 'discovered'
  | 'physically_available'
  | 'hardware_verified';

/**
 * Progressive integration tiers across application, native, OS, driver/HAL, and authorised firmware layers.
 */
export type ProgressiveIntegrationTier =
  | 1 // Application-level APIs
  | 2 // Privileged native interfaces
  | 3 // OS-level services & authorised developer interfaces
  | 4 // Drivers & hardware abstraction layers
  | 5; // Firmware & user-owned hardware interfaces where authorised

export const UOIC_SSA_VERSION = '1.0.0';
export type SupportedPlatformOs = 'linux' | 'android' | 'windows' | 'macos' | 'embedded' | 'cross_platform';
export type SupportedCpuArch = 'x64' | 'arm64' | 'arm32' | 'riscv64' | 'loongarch64' | 'any';

export type ImplementationCompatibilityStatus =
  | 'verified_compatible'
  | 'conditionally_compatible'
  | 'requires_hardware_or_driver'
  | 'reference_only'
  | 'unsupported';

export type ImplementationExecutionMethod =
  | 'usic_bus_operation'
  | 'privilege_pathway_command'
  | 'upf_protocol_frame'
  | 'android_native_agent'
  | 'windows_host_agent'
  | 'secure_element_apdu'
  | 'local_host_inspector';

export interface OperationParameterField {
  name: string;
  type: 'string' | 'number' | 'boolean' | 'object' | 'array';
  required: boolean;
  description: string;
  defaultValue?: unknown;
  allowedValues?: Array<string | number>;
  min?: number;
  max?: number;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  maxItems?: number;
  properties?: OperationParameterField[];
  items?: Omit<OperationParameterField, 'name' | 'required'>;
  allowAdditionalProperties?: boolean;
}

/**
 * LAYER A — Device-Agnostic Generic Capability & Operation Definition.
 * Independent from any manufacturer, OS, SDK, or transport.
 */
export interface GenericCapabilityOperationDef {
  operationKey: string;
  genericCapabilityId: string;
  title: string;
  description: string;
  category:
    | 'host_telemetry'
    | 'network_diagnostics'
    | 'data_processing'
    | 'storage_archive'
    | 'industrial_control'
    | 'mobile_device_management'
    | 'windows_host_management'
    | 'security_attestation'
    | 'protocol_translation';
  aliases: string[];
  inputSchema: OperationParameterField[];
  outputSchema: OperationParameterField[];
  allowAdditionalProperties?: boolean;
  prerequisites: string[];
  constraints: {
    maxExecutionTimeoutMs: number;
    requiresPhysicalTargetLock?: boolean;
    idempotent: boolean;
    mutatesDeviceState: boolean;
  };
  requiredPrivilege: RequiredPrivilegeMechanism;
  riskTier: 'standard' | 'elevated' | 'critical';
  expectedOutcomes: string[];
  verificationSpec: {
    requiredOutputFields: string[];
    requireNonEmptyResult: boolean;
    requireDigestIntegrity: boolean;
  };
  defaultResourceKeyPattern: string;
  supportsRoutineMode: boolean;
  version: string;
}

/**
 * LAYER B — Manufacturer & Platform-Specific Implementation Binding.
 * Maps a Layer A generic operation to verified device/OS/protocol instructions.
 */
export interface ManufacturerImplementationDef {
  implementationId: string;
  operationKey: string;
  manufacturerId: string;
  manufacturerName: string;
  supportedModels: string[];
  firmwareRange: string;
  supportedOs: SupportedPlatformOs[];
  supportedArchitectures: SupportedCpuArch[];
  integrationTier: ProgressiveIntegrationTier;
  requiredInterfaces: Array<DeviceInterfaceKind | 'local_bus' | 'ethernet_industrial' | 'usb_adb' | 'usb_host'>;
  requiredDependencies: string[];
  requiredPermissions: string[];
  requiredAuthority: RequiredPrivilegeMechanism;
  inputSchema: OperationParameterField[];
  outputSchema: OperationParameterField[];
  allowAdditionalProperties?: boolean;
  executionMethod: ImplementationExecutionMethod;
  targetMapping: {
    usicCapabilityId?: string;
    usicOperationId?: string;
    preferredSystemId?: string;
    privilegeOperationKey?: string;
    upfProtocolId?: string;
    upfFrameOperation?: string;
    androidEndpointPath?: string;
    windowsAction?: string;
  };
  knownLimitations: string[];
  verificationMethod: string;
  compatibilityStatus: ImplementationCompatibilityStatus;
  provenanceLevel: HardwareProvenanceLevel;
  documentationUrl: string;
  provenanceNote: string;
  priorityRank: number;
}

/**
 * Normalized Operational Intent produced by UOIC Phase 1.
 */
export interface NormalizedOperationalIntent {
  intentId: string;
  rawIntentText?: string;
  operationKey: string;
  genericCapabilityId: string;
  parameters: Record<string, unknown>;
  mode: 'single_action' | 'autonomous_routine';
  priority: number;
  actorId: string;
  targetDeviceId?: string;
  targetSystemId?: string;
  targetNodeId?: string;
  preferredPlatform?: SupportedPlatformOs;
  preferredManufacturerId?: string;
  requireHardwareVerified?: boolean;
  normalizedAt: string;
}

export interface UoicCompileRequest {
  intentText?: string;
  operationKey?: string;
  parameters?: Record<string, unknown>;
  mode?: 'single_action' | 'autonomous_routine';
  priority?: number;
  actorId: string;
  targetDeviceId?: string;
  targetSystemId?: string;
  targetNodeId?: string;
  preferredPlatform?: SupportedPlatformOs;
  preferredManufacturerId?: string;
  requireHardwareVerified?: boolean;
  allowFallbackPathways?: boolean;
  /** Optional explicit translation backend preference (auto selects native-first / optimal domain backend) */
  preferredBackend?: TranslationBackendId | 'auto';
  /** Force fresh cold compilation instead of reusing a valid cached Dynablock */
  bypassTranslationCache?: boolean;
}

/**
 * Platform-independent, typed, versioned UOIC device instruction.
 */
export interface UoicDeviceInstruction {
  instructionId: string;
  sequence: number;
  method: ImplementationExecutionMethod;
  integrationTier: ProgressiveIntegrationTier;
  targetSystemId?: string;
  targetDeviceId?: string;
  targetNodeId?: string;
  transportProtocol: string;
  actionIdentifier: string;
  parameters: Record<string, unknown>;
  timeoutMs: number;
  expectedOutputFields: string[];
  rollbackHint?: string;
}

export interface UoicAlternativePathway {
  implementationId: string;
  manufacturerName: string;
  executionMethod: ImplementationExecutionMethod;
  integrationTier: ProgressiveIntegrationTier;
  capabilityState: OperationCapabilityState;
  compatibilityStatus: ImplementationCompatibilityStatus;
  availableNow: boolean;
  reason: string;
}

export interface UoicPrerequisiteEvaluation {
  prerequisite: string;
  met: boolean;
  detail: string;
}

export interface UoicIRValidationReport {
  valid: boolean;
  irVersionChecked: string;
  checkedAt: string;
  errors: string[];
  warnings: string[];
}

/**
 * Versioned UOIC Intermediate Representation (UOIC-IR v1.0).
 * Strictly separates compilation from execution; never bypasses authorisation or URAL.
 */
export interface UoicCompiledIR {
  irId: string;
  irVersion: typeof UOIC_IR_VERSION;
  compiledAt: string;
  intentHashSha256: string;
  /** Cryptographic SHA-256 seal covering security-critical and execution fields of this compiled IR */
  irIntegritySha256: string;
  normalizedIntent: NormalizedOperationalIntent;
  genericOperation: GenericCapabilityOperationDef;
  selectedTarget: {
    targetKind: 'local_host' | 'registered_system' | 'udcr_device' | 'federated_peer' | 'unresolved';
    deviceId?: string;
    systemId?: string;
    nodeId: string;
    displayName: string;
    platform: SupportedPlatformOs;
    cpuArch: SupportedCpuArch;
    manufacturer: string;
    model: string;
    capabilityState: OperationCapabilityState;
    provenanceLevel: HardwareProvenanceLevel;
  };
  selectedImplementation?: ManufacturerImplementationDef;
  executionPathway: {
    method: ImplementationExecutionMethod | 'none';
    integrationTier: ProgressiveIntegrationTier;
    privilegePathway?: ExecutionPathwayId;
    requiredAuthority: RequiredPrivilegeMechanism;
    transportProtocol: string;
    resourceKey: string;
    requiresExplicitApproval: boolean;
  };
  instructions: UoicDeviceInstruction[];
  dependencies: string[];
  prerequisitesEvaluation: UoicPrerequisiteEvaluation[];
  authorizationCheck: {
    sdimLifecycleState: string;
    sdimAllowed: boolean;
    dacpRevoked: boolean;
    securityPermissionsChecked: boolean;
    missingPermissions: string[];
    privilegePathwayAuthorized: boolean;
    authorized: boolean;
    reason: string;
  };
  resourceArbitrationPreview: {
    resourceKey: string;
    currentlyFenced: boolean;
    currentlyContended: boolean;
    activeLeaseCount: number;
    queuedWaiters: number;
    advisoryPolicy: string;
  };
  compatibilityValidation: UoicIRValidationReport;
  alternativePathways: UoicAlternativePathway[];
  expectedOutcomes: string[];
  verificationRequirements: {
    requiredOutputFields: string[];
    requireNonEmptyResult: boolean;
    requireDigestIntegrity: boolean;
    verificationMethod: string;
  };
  executable: boolean;
  blockingReasons: string[];
  /** Advisory pre-operation consultation from UDIDE UTKI + Persistent Operational Memory (never grants authority) */
  knowledgeGuidance?: {
    consulted: boolean;
    matchedEntityId?: string;
    matchedEntityName?: string;
    matchedEntityState?: string;
    priorSuccessCount: number;
    priorFailureCount: number;
    revisionDriftDetected: boolean;
    disputedClaimCount: number;
    recommendedMethods: string[];
    advisoryNotes: string[];
    grantsAuthority: false;
  };
  /** FEX-inspired typed, explicitly-sized SSA IR graph + optimization & validation metrics */
  ssaProgram?: UoicSsaProgram;
  ssaValidation?: SsaValidationReport;
  /** Pluggable multi-domain translation backend selection & mixed-pathway plan */
  translationBackend?: SelectedTranslationBackendPlan;
  /** Applied Box64-style runtime compatibility profile snapshot */
  appliedCompatibilityProfile?: ResolvedCompatibilityProfile;
}

/**
 * UECL Target Environment & Progressive Integration Compatibility Profile.
 */
export interface TargetEnvironmentProfile {
  inspectedAt: string;
  targetId: string;
  displayName: string;
  cpuArch: SupportedCpuArch;
  osPlatform: SupportedPlatformOs;
  osVersion: string;
  nativeExecutionEnvironment: string;
  availableApisAndSdks: string[];
  communicationInterfaces: string[];
  hardwareCapabilities: string[];
  supportedProtocols: string[];
  manufacturerRestrictions: string[];
  verifiedPrivilegePathways: ExecutionPathwayId[];
  unavailablePrivilegePathways: ExecutionPathwayId[];
  progressiveIntegrationTiers: Array<{
    tier: ProgressiveIntegrationTier;
    name: string;
    available: boolean;
    provenanceLevel: HardwareProvenanceLevel;
    evidence: string;
  }>;
  provenanceLevel: HardwareProvenanceLevel;
  /** Live host CPU / ISA extension inspection (FEX HostFeatures + Box64 multi-arch adaptation) */
  hostCpuFeatures?: HostCpuFeatureReport;
  /** Advisory persisted knowledge consultation from UDIDE UTKI + Operational Memory (never grants authority) */
  persistedKnowledgeSummary?: {
    consulted: boolean;
    matchedEntityId?: string;
    matchedEntityName?: string;
    evidenceState?: string;
    priorSuccessfulConnectionCount: number;
    priorSuccessfulOperationCount: number;
    priorFailureCount: number;
    revisionDriftDetected: boolean;
    recommendedMethods: string[];
    grantsAuthority: false;
  };
}

export interface UeclExecutionOptions {
  actorId: string;
  explicitApprovalGranted?: boolean;
  approvedBy?: string;
  existingLeaseId?: string;
  allowCompatibilityFallback?: boolean;
  correlationId?: string;
  routineId?: string;
  simulatedHardwareMode?: boolean;
  /** Optional explicit translation backend override (subject to profile & safety rules) */
  preferredBackend?: TranslationBackendId | 'auto';
  /** Bypass dynablock cache read for cold execution or verification */
  bypassTranslationCache?: boolean;
  /** Cooperative cancellation signal (e.g. triggered on revocation, device disconnect, or operator abort) */
  signal?: AbortSignal;
  /** Optional stricter execution timeout ceiling in milliseconds (capped by IR instruction.timeoutMs) */
  timeoutMsOverride?: number;
}

export interface UeclVerificationOutcome {
  verified: boolean;
  checkedFields: string[];
  missingFields: string[];
  outputDigestSha256: string;
  provenanceLevel: HardwareProvenanceLevel;
  summary: string;
}

export interface UeclExecutionResult {
  executionId: string;
  irId: string;
  operationKey: string;
  succeeded: boolean;
  status: 'completed' | 'failed' | 'denied' | 'awaiting_approval' | 'blocked_resource_contention' | 'revoked' | 'cancelled';
  startedAt: string;
  completedAt: string;
  durationMs: number;
  executedMethod: ImplementationExecutionMethod | 'none';
  executedImplementationId?: string;
  fallbackUsed: boolean;
  fallbackReason?: string;
  targetSystemId?: string;
  targetDeviceId?: string;
  targetNodeId: string;
  uralLeaseId?: string;
  uralArbitrated: boolean;
  output?: Record<string, unknown>;
  verification: UeclVerificationOutcome;
  error?: { code: string; message: string };
  summary: string;
  /** FEX + Box64 execution telemetry */
  translationBackendId?: TranslationBackendId;
  executionPathwayMode?: 'native_forwarded' | 'translated' | 'mixed_native_and_translated' | 'interpreted_fallback';
  nativeBridgesInvoked?: string[];
  translationCacheHit?: boolean;
  dynablockKey?: string;
  appliedProfileId?: string;
}

/**
 * ARE — Autonomous Routine Engine (Mode A & Mode B).
 */
export type RoutineTriggerKind =
  | 'scheduled_interval'
  | 'event_triggered'
  | 'conditional_trigger'
  | 'manual_sequence';

export interface RoutineOperatingWindow {
  daysOfWeekUtc?: number[]; // 0 (Sun) - 6 (Sat)
  startHourUtc: number; // 0 - 23
  endHourUtc: number; // 0 - 24
}

export interface RoutineRetryPolicy {
  maxRetries: number;
  backoffMs: number;
  backoffMultiplier: number;
}

export interface RoutineStopConditions {
  maxExecutions?: number;
  maxConsecutiveFailures: number;
  stopAtIso?: string;
  stopOnOutputEquals?: { field: string; value: unknown };
}

export interface RoutineConditionRule {
  metric:
    | 'saie_degradation_risk_gte'
    | 'saie_shortage_risk_gte'
    | 'contended_resources_gte'
    | 'memory_utilization_gte'
    | 'device_stage_equals'
    | 'always_true';
  threshold?: number;
  expectedValue?: string;
  targetDeviceId?: string;
}

export interface RoutineStepSpec {
  stepId: string;
  name?: string;
  compileRequest: Omit<UoicCompileRequest, 'actorId' | 'mode'>;
  dependsOnStepIds?: string[];
  continueOnError?: boolean;
}

export type RoutineLifecycleState =
  | 'pending_approval'
  | 'active'
  | 'running'
  | 'suspended'
  | 'paused_device_disconnected'
  | 'completed_stop_condition'
  | 'halted_failure_threshold'
  | 'revoked_terminated';

export interface RoutineExecutionHistoryEntry {
  runId: string;
  routineId: string;
  runNumber: number;
  triggerReason: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  status:
    | 'succeeded'
    | 'failed'
    | 'skipped_window'
    | 'skipped_condition'
    | 'skipped_concurrent_duplicate'
    | 'deferred_contention'
    | 'revoked_aborted'
    | 'blocked_revalidation';
  stepResults: Array<{
    stepId: string;
    operationKey: string;
    succeeded: boolean;
    attempts: number;
    executionId?: string;
    irId?: string;
    verified: boolean;
    errorCode?: string;
    errorMessage?: string;
    output?: Record<string, unknown>;
  }>;
  summary: string;
}

export interface AutonomousRoutineRecord {
  routineId: string;
  name: string;
  description: string;
  createdBy: string;
  authorizedActorId: string;
  createdAt: string;
  updatedAt: string;
  state: RoutineLifecycleState;
  requiresApproval: boolean;
  approval?: {
    approved: boolean;
    approvedBy: string;
    approvedAt: string;
    scopeHash: string;
    note: string;
  };
  trigger: {
    kind: RoutineTriggerKind;
    intervalSeconds?: number;
    eventTopic?: string;
    condition?: RoutineConditionRule;
  };
  operatingWindow?: RoutineOperatingWindow;
  retryPolicy: RoutineRetryPolicy;
  stopConditions: RoutineStopConditions;
  resourceAwareScheduling: {
    deferOnContention: boolean;
    priority: number;
  };
  boundDeviceIds: string[];
  boundSystemIds: string[];
  steps: RoutineStepSpec[];
  totalRuns: number;
  successfulRuns: number;
  failedRuns: number;
  consecutiveFailures: number;
  lastRunAt?: string;
  lastRunId?: string;
  lastRunStatus?: RoutineExecutionHistoryEntry['status'];
  lastRevalidationAt?: string;
  lastRevalidationPassed?: boolean;
  statusNote: string;
  revocationReason?: string;
}

export interface BackgroundServiceCapabilityReport {
  inspectedAt: string;
  hostPlatform: NodeJS.Platform;
  managedServiceAvailable: boolean;
  serviceMechanism: 'systemd_linux' | 'launchd_macos' | 'windows_service' | 'android_workmanager_foreground' | 'in_process_persistent_scheduler';
  persistedAcrossProcessRestart: true;
  note: string;
}

/* ============================================================================
 * FEX-Emu & Box64 Architectural Integration Types (Clean-Room TypeScript)
 * ============================================================================ */

/**
 * Nine strictly isolated technical translation domains.
 * Prevents conflating CPU ISA translation with OS syscalls, ABIs, drivers, or hardware protocols.
 */
export type TranslationDomain =
  | 'cpu_isa'
  | 'os_syscall'
  | 'application_api'
  | 'native_abi_thunk'
  | 'device_command'
  | 'comm_protocol'
  | 'hardware_interface'
  | 'industrial_protocol'
  | 'privileged_interface';

/**
 * Explicitly sized scalar, vector, memory, handle, and payload value types (FEX IR.json discipline).
 */
export type SsaValueType =
  | 'scalar_i8'
  | 'scalar_i16'
  | 'scalar_i32'
  | 'scalar_i64'
  | 'scalar_f64'
  | 'vector_v128'
  | 'vector_v256'
  | 'mem_ptr'
  | 'handle_ref'
  | 'bool'
  | 'bytes'
  | 'utf8_str'
  | 'json_struct'
  | 'void';

export type SsaValueClass = 'scalar' | 'vector' | 'memory' | 'control' | 'payload' | 'void';

export type SsaOpcode =
  | 'ConstScalar'
  | 'ConstString'
  | 'ConstStruct'
  | 'ScalarAdd'
  | 'ScalarMul'
  | 'ScalarCmpEq'
  | 'ScalarClamp'
  | 'VectorSplat'
  | 'VectorHashDigest'
  | 'LoadParam'
  | 'LoadMem'
  | 'StoreMem'
  | 'MemFence'
  | 'ValidateInput'
  | 'AssertAuthority'
  | 'AcquireUralFence'
  | 'SyscallInvoke'
  | 'HostThunkCall'
  | 'BusOperationCall'
  | 'ProtocolFrameEmit'
  | 'PrivilegeBoundaryCall'
  | 'VerifyDigest'
  | 'Phi'
  | 'BranchCond'
  | 'Jump'
  | 'Return'
  | 'TrapUnsupported';

export interface SsaOperand {
  kind: 'ssa_ref' | 'immediate' | 'block_ref' | 'symbol';
  value: string | number | boolean | Record<string, unknown>;
  type: SsaValueType;
  bitWidth: number;
}

export interface SsaInstruction {
  instId: string;
  /** SSA virtual result register (e.g. %v1). Omitted for void/terminator ops. */
  dest?: string;
  opcode: SsaOpcode;
  domain: TranslationDomain;
  valueClass: SsaValueClass;
  resultType: SsaValueType;
  resultBitWidth: number;
  operands: SsaOperand[];
  /** Explicit side-effect classification (pure ops may be folded/eliminated; side-effect ops are preserved) */
  hasSideEffects: boolean;
  /** Assigned virtual execution slot from Register/Slot Allocation pass */
  allocatedSlot?: string;
  /** Optional native bridge or subsystem target symbol */
  targetSymbol?: string;
  annotation?: string;
}

export interface SsaBasicBlock {
  blockId: string;
  label: string;
  predecessors: string[];
  successors: string[];
  instructions: SsaInstruction[];
}

export interface SsaOptimizationPassReport {
  passName:
    | 'ConstantPropagationPass'
    | 'RedundantOpEliminationPass'
    | 'DeadCodeEliminationPass'
    | 'VirtualSlotAllocationPass';
  applied: boolean;
  instructionsBefore: number;
  instructionsAfter: number;
  constantsFolded: number;
  deadOpsEliminated: number;
  redundantOpsEliminated: number;
  slotsAllocated: number;
  durationMicros: number;
}

export interface UoicSsaProgram {
  ssaVersion: typeof UOIC_SSA_VERSION;
  programId: string;
  operationKey: string;
  primaryDomain: TranslationDomain;
  crossedDomains: TranslationDomain[];
  targetArch: SupportedCpuArch;
  entryBlockId: string;
  blocks: SsaBasicBlock[];
  optimizationPasses: SsaOptimizationPassReport[];
  totalInstructionsBeforeOpt: number;
  totalInstructionsAfterOpt: number;
  allocatedVirtualSlots: number;
  programHashSha256: string;
}

export interface SsaValidationReport {
  valid: boolean;
  checkedBlocks: number;
  checkedInstructions: number;
  ssaUniqueDefsVerified: boolean;
  dominanceVerified: boolean;
  typeWidthIntegrityVerified: boolean;
  domainBoundaryVerified: boolean;
  errors: string[];
  warnings: string[];
}

/**
 * Pluggable Multi-Domain Translation Backends (UOIC + UECL).
 */
export type TranslationBackendId =
  | 'native-direct-forward'
  | 'static-ssa-compiler'
  | 'dynamic-block-recompiler'
  | 'protocol-frame-translator'
  | 'safe-interpreter-fallback';

export interface TranslationBackendDescriptor {
  backendId: TranslationBackendId;
  name: string;
  inspiration: 'FEX-Emu' | 'Box64' | 'SoSC-Original' | 'Combined';
  compilationStrategy: 'native_forward' | 'static_ahead_of_time' | 'dynamic_cached_block' | 'domain_protocol_codec' | 'interpreted_fallback';
  supportedDomains: TranslationDomain[];
  supportedArchs: SupportedCpuArch[];
  supportsMixedPathways: boolean;
  supportsCaching: boolean;
  priorityRank: number;
  description: string;
}

export interface SelectedTranslationBackendPlan {
  selectedBackendId: TranslationBackendId;
  selectionReason: string;
  executionPathwayMode: 'native_forwarded' | 'translated' | 'mixed_native_and_translated' | 'interpreted_fallback';
  mixedPathwayStages: Array<{
    stageId: string;
    domain: TranslationDomain;
    pathway: 'native_forwarded' | 'translated' | 'interpreted';
    bridgeOrSubsystem: string;
  }>;
  fallbackBackendId?: TranslationBackendId;
  candidateBackendsEvaluated: Array<{
    backendId: TranslationBackendId;
    eligible: boolean;
    reason: string;
  }>;
}

/**
 * Live Host CPU & Multi-Architecture Feature Report (FEX HostFeatures + Box64 multi-arch).
 */
export interface HostCpuFeatureReport {
  inspectedAt: string;
  hostArch: SupportedCpuArch;
  rawNodeArch: string;
  hostPlatform: NodeJS.Platform;
  logicalCoreCount: number;
  cpuModel: string;
  detectedIsaExtensions: string[];
  vectorWidthBits: number;
  hasHardwareCryptoAccel: boolean;
  probedFromProcCpuinfo: boolean;
  supportedTargetDescriptors: Array<{
    arch: SupportedCpuArch;
    isLiveHostArch: boolean;
    nativeExecutionVerifiedOnThisHost: boolean;
    requiredExtensionsForAccel: string[];
    adaptationNote: string;
  }>;
}

/**
 * Box64-inspired Dynablock / Compiled Translation Cache types.
 */
export interface CachedTranslationBlock {
  blockKey: string;
  operationKey: string;
  implementationId: string;
  backendId: TranslationBackendId;
  targetArch: SupportedCpuArch;
  profileId: string;
  profileVersion: number;
  authScopeHash: string;
  compiledAt: string;
  lastUsedAt: string;
  hitCount: number;
  estimatedBytes: number;
  ir: UoicCompiledIR;
}

export interface TranslationCacheStats {
  enabled: boolean;
  entryCount: number;
  maxEntries: number;
  estimatedMemoryBytes: number;
  maxMemoryBytes: number;
  hits: number;
  misses: number;
  hitRate: number;
  evictions: number;
  invalidations: number;
  lastInvalidationReason?: string;
  lastInvalidationAt?: string;
}

/**
 * FEX ThunkLibs + Box64 wrappedlibs/bridge.c inspired Native Bridge Registry.
 */
export interface NativeBridgeDescriptor {
  bridgeId: string;
  name: string;
  domain: TranslationDomain;
  guestInterface: string;
  hostTarget: string;
  abiBoundary: string;
  callingConvention: string;
  availableOnLiveHost: boolean;
  provenanceLevel: HardwareProvenanceLevel;
  invocationCount: number;
  lastInvokedAt?: string;
  notes: string;
}

/**
 * Box64 box64rc-inspired Hierarchical Runtime Compatibility Profiles.
 */
export type CompatibilityProfileScope = 'global' | 'architecture' | 'target_device_or_system' | 'operation';

export interface CompatibilityProfileRule {
  profileId: string;
  name: string;
  scope: CompatibilityProfileScope;
  /** '*' for global, arch name for architecture, deviceId/systemId for target, operationKey for operation */
  matchPattern: string;
  version: number;
  updatedAt: string;
  updatedBy: string;
  settings: {
    preferNativeForwarding?: boolean;
    enableDynablockCache?: boolean;
    enableSsaOptimizations?: boolean;
    safeFlagsMode?: 'strict' | 'balanced' | 'aggressive';
    preferredBackend?: TranslationBackendId | 'auto';
    allowInterpreterFallback?: boolean;
    maxExposedCpuCores?: number;
    memoryBudgetMb?: number;
    signalRecoveryPolicy?: 'fail_closed' | 'structured_fallback';
  };
  notes?: string;
}

export interface ResolvedCompatibilityProfile {
  resolvedProfileId: string;
  versionHash: string;
  matchedRuleIds: string[];
  preferNativeForwarding: boolean;
  enableDynablockCache: boolean;
  enableSsaOptimizations: boolean;
  safeFlagsMode: 'strict' | 'balanced' | 'aggressive';
  preferredBackend: TranslationBackendId | 'auto';
  allowInterpreterFallback: boolean;
  maxExposedCpuCores: number;
  memoryBudgetMb: number;
  signalRecoveryPolicy: 'fail_closed' | 'structured_fallback';
}

/**
 * Measurable Benchmark Report (zero fabricated performance numbers).
 */
export interface OperationalBenchmarkSuiteResult {
  executedAt: string;
  hostArch: SupportedCpuArch;
  hostPlatform: NodeJS.Platform;
  nodeVersion: string;
  iterations: number;
  compilationAndCaching: {
    coldCompileAvgMs: number;
    warmCacheLookupAvgMs: number;
    cacheSpeedupFactor: number;
    cacheHitRate: number;
  };
  ssaOptimization: {
    unoptimizedInstructionCount: number;
    optimizedInstructionCount: number;
    instructionReductionPercent: number;
    optimizationPassAvgMs: number;
    validationAvgMs: number;
  };
  backendComparison: Array<{
    backendId: TranslationBackendId;
    avgLatencyMs: number;
    succeeded: boolean;
    outputDigestSha256: string;
  }>;
  behavioralEquivalenceVerified: boolean;
  memoryDeltaBytes: number;
  honestScopeNote: string;
}

