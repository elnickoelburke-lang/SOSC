/**
 * UMADE — SoSC Universal Multi-Architecture Deployment & Execution
 * Canonical domain types for architecture detection, signed deployment manifests,
 * native binary selection, translation fallback evaluation, and security governance.
 */

export type UmadeCpuArchitecture =
  | 'arm64'
  | 'arm32'
  | 'x86_64'
  | 'x86'
  | 'riscv64'
  | 'loongarch64'
  | 'universal'
  | 'unknown';

export type UmadeOperatingSystem = 'android' | 'linux' | 'windows' | 'macos' | 'unknown';

export type UmadeAbiIdentifier =
  | 'arm64-v8a'
  | 'armeabi-v7a'
  | 'android-x86_64'
  | 'android-x86'
  | 'linux-gnu-sysv-amd64'
  | 'linux-musl-sysv-amd64'
  | 'linux-gnu-aapcs64'
  | 'linux-musl-aapcs64'
  | 'linux-gnu-armhf'
  | 'win64-msvc-x64'
  | 'win64-msvc-arm64'
  | 'win32-msvc-x86'
  | 'darwin-macho-arm64'
  | 'darwin-macho-x86_64'
  | 'darwin-macho-universal'
  | 'unknown';

export type UmadeBinaryFormat =
  | 'elf64'
  | 'elf32'
  | 'pe64'
  | 'pe32'
  | 'macho64'
  | 'macho-universal'
  | 'apk'
  | 'aab';

export type UmadeCompatibilityStatus =
  | 'verified_native'
  | 'ci_built_pending_hardware'
  | 'translation_candidate'
  | 'incompatible'
  | 'revoked';

export type UmadeHardwareValidationState = 'VERIFIED_ON_HOST' | 'PENDING';

export interface UmadeTranslationEngineStatus {
  engineId: 'fex_emu' | 'box64' | 'box86' | 'qemu_user' | 'rosetta2' | 'windows_prism';
  name: string;
  available: boolean;
  authorized: boolean;
  executablePath?: string;
  supportedHostOs: UmadeOperatingSystem[];
  supportedHostArch: UmadeCpuArchitecture[];
  supportedGuestTargets: Array<{
    os: UmadeOperatingSystem;
    cpuArch: UmadeCpuArchitecture;
    abi?: UmadeAbiIdentifier;
  }>;
  estimatedOverhead: 'low' | 'moderate' | 'high';
  memoryOverheadMb: number;
  notes: string;
}

export interface UmadeArchitectureProfile {
  profileId: string;
  detectedAt: string;
  hostname: string;
  cpuArch: UmadeCpuArchitecture;
  endianness: 'LE' | 'BE';
  wordSizeBits: 32 | 64;
  os: UmadeOperatingSystem;
  osName: string;
  osVersion: string;
  kernelVersion: string;
  abi: UmadeAbiIdentifier;
  callingConvention: string;
  libc?: 'glibc' | 'musl' | 'bionic' | 'msvcrt' | 'libsystem' | 'unknown';
  libcVersion?: string;
  runtimeEnvironment: {
    runtime: string;
    version: string;
    v8Version?: string;
    opensslVersion?: string;
    isContainerized: boolean;
  };
  instructionSetCapabilities: string[];
  nativeExecutionSupported: boolean;
  availableDependencies: string[];
  translationEngines: UmadeTranslationEngineStatus[];
  restrictions: {
    isRootOrAdmin: boolean;
    privilegeElevationAllowed: false;
    autoPrivilegedInstallAllowed: false;
    notes: string[];
  };
  hardwareValidation: UmadeHardwareValidationState;
}

export interface UmadeSignatureMetadata {
  algorithm: 'ed25519';
  publisherId: string;
  keyId: string;
  signatureBase64: string;
  signedAt: string;
}

export interface UmadeBuildProvenance {
  repository: string;
  commitSha: string;
  workflowName: string;
  buildTimestamp: string;
  toolchain: string;
  runnerOs: string;
  hardwareValidation: UmadeHardwareValidationState;
}

export interface UmadeManifestBinaryEntry {
  entryId: string;
  componentId: string;
  version: string;
  os: UmadeOperatingSystem;
  cpuArch: UmadeCpuArchitecture;
  abi: UmadeAbiIdentifier;
  supportedArchitectures?: UmadeCpuArchitecture[];
  minOsVersion: string;
  requiredDependencies: string[];
  runtimeRequirements: {
    minMemoryMb: number;
    requiresPrivilege?: boolean;
    runtimeName?: string;
    minRuntimeVersion?: string;
  };
  hardwareCapabilities: string[];
  fileFormat: UmadeBinaryFormat;
  binaryLocation: string;
  sha256: string;
  sizeBytes?: number;
  signature: UmadeSignatureMetadata;
  buildProvenance: UmadeBuildProvenance;
  compatibilityStatus: UmadeCompatibilityStatus;
}

export interface UmadeDeploymentManifest {
  schemaVersion: '1.0.0';
  manifestId: string;
  releaseVersion: string;
  generatedAt: string;
  publisherId: string;
  signature?: UmadeSignatureMetadata;
  binaries: UmadeManifestBinaryEntry[];
}

export interface UmadeTrustedPublisher {
  publisherId: string;
  displayName: string;
  keyId: string;
  publicKeyPem: string;
  trustedAt: string;
  revoked: boolean;
  revokedAt?: string;
  revocationReason?: string;
}

export interface UmadeRevocationRecord {
  revocationId: string;
  targetType: 'publisher' | 'entry' | 'sha256';
  targetId: string;
  reason: string;
  revokedBy: string;
  revokedAt: string;
}

export interface UmadeCandidateEvaluation {
  entryId: string;
  componentId: string;
  version: string;
  os: UmadeOperatingSystem;
  cpuArch: UmadeCpuArchitecture;
  abi: UmadeAbiIdentifier;
  compatible: boolean;
  mode: 'native' | 'translated' | 'incompatible';
  rankScore: number;
  reasons: string[];
  missingDependencies: string[];
  missingCapabilities: string[];
  signatureValid: boolean;
  publisherTrusted: boolean;
  revoked: boolean;
  translationEngine?: UmadeTranslationEngineStatus;
}

export interface UmadeTranslationAlternative {
  entryId: string;
  componentId: string;
  version: string;
  engineId: UmadeTranslationEngineStatus['engineId'];
  engineName: string;
  guestOs: UmadeOperatingSystem;
  guestArch: UmadeCpuArchitecture;
  guestAbi: UmadeAbiIdentifier;
  emulationNecessary: boolean;
  engineAvailable: boolean;
  engineAuthorized: boolean;
  estimatedOverhead: 'low' | 'moderate' | 'high';
  memoryOverheadMb: number;
  requiresExplicitAuthorization: true;
  notes: string;
}

export interface UmadeSelectionResult {
  componentId: string;
  targetProfileId: string;
  selectedMode: 'native' | 'translation_available' | 'rejected';
  selectedEntry?: UmadeManifestBinaryEntry;
  selectedTranslation?: UmadeTranslationAlternative;
  candidatesEvaluated: UmadeCandidateEvaluation[];
  translationAlternatives: UmadeTranslationAlternative[];
  rejectionReasons: string[];
}

export interface UmadeDeploymentRequest {
  requestId?: string;
  componentId: string;
  version?: string;
  actorId: string;
  targetNodeId?: string;
  targetProfile?: UmadeArchitectureProfile;
  allowTranslation?: boolean;
  preferredTranslationEngine?: UmadeTranslationEngineStatus['engineId'];
  executeAfterVerify?: boolean;
  executionArgs?: string[];
  artifactRootDir?: string;
  /** Optional raw binary buffer override for integrity check in tests/staging without mutating disk outside root */
  stagedBinaryPath?: string;
  verifyBinaryHeader?: boolean;
  timeoutMs?: number;
  leaseTtlMs?: number;
}

export interface UmadeDeploymentRecord {
  deploymentId: string;
  componentId: string;
  version: string;
  entryId?: string;
  actorId: string;
  targetNodeId: string;
  status:
    | 'succeeded'
    | 'rejected_incompatible'
    | 'rejected_security'
    | 'rejected_integrity'
    | 'rejected_revoked'
    | 'rejected_arbitration'
    | 'rejected_dependency'
    | 'execution_failed'
    | 'rolled_back';
  executionMode: 'native' | 'translated' | 'none';
  translationEngineUsed?: string;
  selectedAbi?: UmadeAbiIdentifier;
  selectedOs?: UmadeOperatingSystem;
  selectedArch?: UmadeCpuArchitecture;
  actualEnvironment: {
    os: UmadeOperatingSystem;
    osVersion: string;
    cpuArch: UmadeCpuArchitecture;
    abi: UmadeAbiIdentifier;
    hostname: string;
  };
  verification: {
    schemaValid: boolean;
    signatureValid: boolean;
    publisherTrusted: boolean;
    checksumVerified: boolean;
    dependenciesVerified: boolean;
    permissionAuthorized: boolean;
    arbitrationGranted: boolean;
    revocationChecked: boolean;
    leaseId?: string;
  };
  executionResult?: {
    executed: boolean;
    exitCode?: number;
    stdout?: string;
    stderr?: string;
    durationMs?: number;
    commandSummary?: string;
  };
  reason: string;
  hardwareValidation: UmadeHardwareValidationState;
  startedAt: string;
  completedAt: string;
}

export interface UmadeRollbackRecord {
  rollbackId: string;
  componentId: string;
  targetNodeId: string;
  fromVersion: string;
  toVersion: string;
  toEntryId: string;
  actorId: string;
  reason: string;
  status: 'rolled_back' | 'rejected';
  timestamp: string;
}
