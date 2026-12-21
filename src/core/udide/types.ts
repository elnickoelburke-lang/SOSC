/**
 * Universal Device Intelligence & Discovery Engine (UDIDE) — Domain Types
 *
 * Strictly separates external technical research, evidence provenance, and
 * binary/protocol intelligence from live hardware execution authority.
 */

export type EvidenceState =
  | 'DISCOVERED'
  | 'DOCUMENTED'
  | 'CORROBORATED'
  | 'VERIFIED'
  | 'PARTIALLY_VERIFIED'
  | 'DISPUTED'
  | 'OUTDATED'
  | 'CONFLICTING'
  | 'UNKNOWN'
  | 'UNAVAILABLE';

export const ALL_EVIDENCE_STATES: readonly EvidenceState[] = [
  'DISCOVERED',
  'DOCUMENTED',
  'CORROBORATED',
  'VERIFIED',
  'PARTIALLY_VERIFIED',
  'DISPUTED',
  'OUTDATED',
  'CONFLICTING',
  'UNKNOWN',
  'UNAVAILABLE',
] as const;

export type DiscoveryChannelKind =
  | 'internal_sosc'
  | 'code_repository'
  | 'kernel_os_source'
  | 'standards_registry'
  | 'academic_research'
  | 'web_archive'
  | 'manufacturer_portal'
  | 'web_search'
  | 'protocol_decoder'
  | 'community_forum';

export type ResearchDimension =
  | 'identity'
  | 'chipset_isa'
  | 'interfaces'
  | 'protocols'
  | 'drivers_libraries'
  | 'sdk_apis'
  | 'binary_registers'
  | 'archived_docs';

export const ALL_RESEARCH_DIMENSIONS: readonly ResearchDimension[] = [
  'identity',
  'chipset_isa',
  'interfaces',
  'protocols',
  'drivers_libraries',
  'sdk_apis',
  'binary_registers',
  'archived_docs',
] as const;

export type KnowledgeEntityType =
  | 'device'
  | 'chipset'
  | 'interface'
  | 'protocol'
  | 'binary_spec'
  | 'register_map'
  | 'instruction_set'
  | 'driver_library'
  | 'decoder_emulator'
  | 'sdk_api'
  | 'documentation';

export type KnowledgeRelationType =
  | 'USES_CHIPSET'
  | 'EXPOSES_INTERFACE'
  | 'SPEAKS_PROTOCOL'
  | 'HAS_BINARY_SPEC'
  | 'HAS_REGISTER_MAP'
  | 'USES_ISA'
  | 'SUPPORTED_BY_DRIVER'
  | 'DECODED_BY'
  | 'DOCUMENTED_BY'
  | 'SHARES_COMPONENT_WITH'
  | 'RELATED_DEVICE';

export type OsiLayerNumber = 1 | 2 | 3 | 4 | 5 | 6 | 7;

export type ProviderAvailabilityStatus =
  | 'available'
  | 'rate_limited'
  | 'unconfigured_credentials'
  | 'degraded'
  | 'disabled';

export interface ProviderRateLimitInfo {
  maxRequestsPerMinute: number;
  remainingInWindow: number;
  resetAtIso?: string;
  respectsRobotsTxt: boolean;
}

export interface DiscoveryProviderDescriptor {
  providerId: string;
  displayName: string;
  channelKind: DiscoveryChannelKind;
  description: string;
  status: ProviderAvailabilityStatus;
  requiresCredentials: boolean;
  requiredEnvVars: string[];
  credentialsConfigured: boolean;
  supportedDimensions: ResearchDimension[];
  coverageNotes: string;
  rateLimit: ProviderRateLimitInfo;
  externalNetwork: boolean;
}

export interface DiscoveryQuery {
  query: string;
  dimensions?: ResearchDimension[];
  providerIds?: string[];
  manufacturer?: string;
  model?: string;
  productId?: string;
  usbVendorId?: string;
  usbProductId?: string;
  chipset?: string;
  protocolHint?: string;
  maxResultsPerProvider?: number;
}

export interface SanitizationReport {
  originalLength: number;
  sanitizedLength: number;
  strippedHtmlTags: boolean;
  promptInjectionDetected: boolean;
  suspiciousPatterns: string[];
  rejectedUnsafeUrl: boolean;
}

export interface RawDiscoveryItem {
  itemId: string;
  providerId: string;
  providerName: string;
  channelKind: DiscoveryChannelKind;
  dimension: ResearchDimension;
  title: string;
  summary: string;
  url?: string;
  sourceDomain?: string;
  publishedAt?: string;
  retrievedAt: string;
  license?: string;
  authorOrOrg?: string;
  sourceAuthority: 'manufacturer' | 'standards_body' | 'open_source' | 'academic' | 'archive' | 'internal_sosc' | 'community';
  extractedMetadata: {
    manufacturer?: string;
    model?: string;
    chipset?: string;
    architectureIsa?: string;
    osPlatforms?: string[];
    interfaces?: string[];
    protocols?: string[];
    usbVendorId?: string;
    usbProductId?: string;
    registerHints?: string[];
    sdksOrDrivers?: string[];
    starsOrCitations?: number;
  };
  provenanceHash: string;
  sanitization: SanitizationReport;
}

export interface ProviderQueryOutcome {
  providerId: string;
  providerName: string;
  channelKind: DiscoveryChannelKind;
  status: 'succeeded' | 'unconfigured_credentials' | 'rate_limited' | 'error' | 'blocked_by_policy' | 'skipped';
  itemCount: number;
  latencyMs: number;
  rateLimitRemaining?: number;
  message: string;
  honestCoverageNote: string;
}

export interface EvidenceCitation {
  citationId: string;
  providerId: string;
  providerName: string;
  channelKind: DiscoveryChannelKind;
  sourceAuthority: RawDiscoveryItem['sourceAuthority'];
  title: string;
  url?: string;
  license?: string;
  retrievedAt: string;
  provenanceHash: string;
  excerpt: string;
}

export interface VerificationRecord {
  verificationId: string;
  verifiedBy: string;
  verifiedAt: string;
  outcome: 'passed' | 'failed' | 'inconclusive';
  method: 'physical_hardware_test' | 'protocol_capture_validation' | 'isolated_decoder_test' | 'driver_conformance';
  hardwareRevision?: string;
  firmwareVersion?: string;
  testConditions: string;
  notes?: string;
}

export interface EvidenceClaim {
  claimId: string;
  entityId: string;
  attributeKey: string;
  value: string;
  state: EvidenceState;
  independentSourceCount: number;
  citations: EvidenceCitation[];
  conflictWithClaimIds: string[];
  conflictExplanation?: string;
  verifications: VerificationRecord[];
  createdAt: string;
  updatedAt: string;
}

export interface KnowledgeRevision {
  version: number;
  timestamp: string;
  actorId: string;
  changeSummary: string;
  evidenceState: EvidenceState;
  changedFields: string[];
}

export interface KnowledgeEntity {
  entityId: string;
  type: KnowledgeEntityType;
  name: string;
  canonicalKey: string;
  summary: string;
  manufacturer?: string;
  model?: string;
  productId?: string;
  hardwareRevision?: string;
  chipset?: string;
  architectureIsa?: string;
  osName?: string;
  osVersion?: string;
  firmwareVersion?: string;
  bootloader?: string;
  usbVendorId?: string;
  usbProductId?: string;
  physicalInterfaces: string[];
  wirelessInterfaces: string[];
  diagnosticInterfaces: string[];
  protocols: string[];
  sdksAndApis: string[];
  driversAndLibraries: string[];
  tags: string[];
  license?: string;
  evidenceState: EvidenceState;
  version: number;
  citations: EvidenceCitation[];
  linkedSoSCIds: {
    udcrDeviceId?: string;
    mhcrManufacturerId?: string;
    upfProtocolId?: string;
    uoicOperationIds?: string[];
  };
  attributes: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
  revisionHistory: KnowledgeRevision[];
}

export interface KnowledgeRelation {
  relationId: string;
  fromEntityId: string;
  toEntityId: string;
  relationType: KnowledgeRelationType;
  evidenceState: EvidenceState;
  inheritedHypothesis: boolean;
  rationale: string;
  citations: EvidenceCitation[];
  createdAt: string;
  updatedAt: string;
}

export interface BinaryFieldLayout {
  name: string;
  bitOffset: number;
  bitLength: number;
  dataType: 'uint' | 'int' | 'flags' | 'bytes' | 'ascii' | 'crc' | 'float' | 'reserved';
  endianness?: 'big' | 'little' | 'none';
  description: string;
}

export interface RegisterMapEntry {
  addressHex: string;
  name: string;
  widthBits: number;
  access: 'RO' | 'WO' | 'RW' | 'RC' | 'UNKNOWN';
  resetValueHex?: string;
  description: string;
}

export interface ProtocolStateTransition {
  fromState: string;
  event: string;
  toState: string;
  notes?: string;
}

export interface BinaryProtocolSpec {
  specId: string;
  name: string;
  protocolId: string;
  osiLayer: OsiLayerNumber;
  osiLayerName: string;
  endianness: 'big' | 'little' | 'mixed' | 'unknown';
  encoding: string;
  framingDescription: string;
  checksumOrIntegrity?: string;
  bitByteLayout: BinaryFieldLayout[];
  stateMachine: ProtocolStateTransition[];
  registerMap: RegisterMapEntry[];
  instructionSetFamily?: string;
  commandSet: Array<{ opcodeHex: string; name: string; direction: 'host_to_device' | 'device_to_host' | 'bidirectional'; description: string }>;
  decoderAndEmulationRefs: Array<{ name: string; url?: string; license?: string; language?: string }>;
  layerSeparation: {
    reception: string;
    framing: string;
    interpretation: string;
    applicationCommands: string;
    executionAuthority: 'external_sosc_only';
  };
  evidenceState: EvidenceState;
  linkedUpfProtocolId?: string;
  citations: EvidenceCitation[];
  version: number;
  createdAt: string;
  updatedAt: string;
}

export interface CrossReferenceConflict {
  conflictId: string;
  attributeKey: string;
  values: Array<{
    value: string;
    providerIds: string[];
    sourceAuthorities: RawDiscoveryItem['sourceAuthority'][];
    urls: string[];
  }>;
  resolutionStatus: 'unresolved' | 'resolved_by_verification';
  note: string;
}

export interface CrossReferenceReport {
  totalRawItems: number;
  deduplicatedCount: number;
  duplicatesRemoved: number;
  distinctProvidersContributed: number;
  corroboratedAttributes: Array<{
    attributeKey: string;
    value: string;
    providerCount: number;
    evidenceState: EvidenceState;
  }>;
  conflicts: CrossReferenceConflict[];
  sharedComponentMatches: Array<{
    entityId: string;
    entityName: string;
    entityType: KnowledgeEntityType;
    sharedOn: string;
    inheritedHypothesisNote: string;
  }>;
}

export interface DeviceResearchRequest {
  query?: string;
  udcrDeviceId?: string;
  manufacturer?: string;
  model?: string;
  productId?: string;
  hardwareRevision?: string;
  usbVendorId?: string;
  usbProductId?: string;
  chipset?: string;
  osName?: string;
  firmwareVersion?: string;
  protocolHint?: string;
  dimensions?: ResearchDimension[];
  providerIds?: string[];
  actorId?: string;
}

export interface CompatibilityRecommendation {
  entityId: string;
  entityName: string;
  advisoryOnly: true;
  executionAuthorityGranted: false;
  udcrLink?: {
    deviceId: string;
    highestVerifiedStage: string;
    online: boolean;
  };
  mhcrMatches: Array<{
    manufacturerId: string;
    manufacturerName: string;
    sector: string;
    officialSdks: string[];
  }>;
  upfProtocolMatches: Array<{
    protocolId: string;
    name: string;
    osiLayer: number;
    uphicStage?: string;
  }>;
  uoicCandidateOperations: Array<{
    operationId: string;
    name: string;
    category: string;
    requiresAuthorization: boolean;
  }>;
  readinessSummary: string;
  evidenceState: EvidenceState;
}

export interface AdaptiveDiscoveryRequest {
  deviceLabel: string;
  usbVendorId?: string;
  usbProductId?: string;
  chipsetHint?: string;
  interfaceHint?: string;
  sampleFrameHex?: string;
  sampleFrameUtf8?: string;
  providerIds?: string[];
  actorId?: string;
}

export interface AdaptiveDiscoveryResult {
  sessionId: string;
  deviceLabel: string;
  timestamp: string;
  safetyBoundary: {
    liveHardwareCommandsSent: 0;
    speculativeInstructionsExecuted: false;
    executionAuthorityGranted: false;
    isolationMode: 'offline_read_only_analysis';
  };
  expandedFingerprints: string[];
  structuralPayloadProfile?: {
    byteLength: number;
    entropyBitsPerByte: number;
    printableAsciiRatio: number;
    detectedFramingHints: string[];
    matchedUpfProtocolId?: string;
    decodePreview?: Record<string, unknown>;
  };
  candidateSpecs: Array<{
    specId: string;
    name: string;
    osiLayer: OsiLayerNumber;
    evidenceState: EvidenceState;
    matchReason: string;
  }>;
  relatedDiscoveries: RawDiscoveryItem[];
  providerOutcomes: ProviderQueryOutcome[];
  isolatedValidationStatus: 'documented_hypothesis_only' | 'isolated_decoder_matched' | 'insufficient_evidence';
  recommendedNextSteps: string[];
}

export interface ResearchSession {
  sessionId: string;
  kind: 'universal_search' | 'device_research' | 'adaptive_unknown_device';
  querySummary: string;
  actorId: string;
  startedAt: string;
  completedAt: string;
  dimensions: ResearchDimension[];
  providerOutcomes: ProviderQueryOutcome[];
  rawItemCount: number;
  deduplicatedItems: RawDiscoveryItem[];
  crossReference: CrossReferenceReport;
  affectedEntityIds: string[];
  createdClaimIds: string[];
  honestLimitations: string[];
}

export interface UdideSecurityPolicy {
  allowedSchemes: readonly ['http:', 'https:'];
  blockPrivateAndLoopbackIps: true;
  blockCloudMetadataEndpoints: true;
  maxResponseBytes: number;
  requestTimeoutMs: number;
  maxRedirects: number;
  enforceRobotsTxt: boolean;
  treatAllExternalContentAsUntrusted: true;
  allowDirectHardwareExecution: false;
}

export type UdideFetchFn = (
  input: string | URL,
  init?: RequestInit
) => Promise<{
  ok: boolean;
  status: number;
  statusText: string;
  headers: { get(name: string): string | null };
  text(): Promise<string>;
}>;

/**
 * Persistent Connection Intelligence Record (strictly non-secret).
 * Never stores passwords, private keys, access tokens, or raw credentials.
 */
export interface ConnectionKnowledgeRecord {
  recordId: string;
  deviceIdentityRef: string;
  entityId?: string;
  connectionMethod: string;
  transport: string;
  nonSecretConfig: Record<string, string | number | boolean>;
  prerequisites: string[];
  compatibleSoftwareVersions: string[];
  hardwareRevision?: string;
  firmwareVersion?: string;
  establishmentResult: 'succeeded' | 'failed' | 'degraded';
  knownLimitations: string[];
  approvedFallbackMethods: string[];
  lastSuccessfulAt?: string;
  lastAttemptAt: string;
  revalidationRequired: boolean;
  revalidationReason?: string;
  evidenceState: EvidenceState;
  supersededByRecordId?: string;
  reviewByIso?: string;
  version: number;
  createdAt: string;
  updatedAt: string;
}

/**
 * Persistent Operational Intelligence Record (both successful and failed runs).
 * Strictly informational: historical success NEVER grants future execution authority.
 */
export interface OperationalKnowledgeRecord {
  recordId: string;
  requestedOperation: string;
  deviceOrSubsystemRef: string;
  entityId?: string;
  preconditions: string[];
  requiredCapabilities: string[];
  requiredPermissions: string[];
  approvedExecutionPath: string;
  outcome: 'succeeded' | 'failed' | 'partially_succeeded' | 'aborted';
  failureCategory?: string;
  errorSummary?: string;
  observedLimitations: string[];
  recoveryOutcome?: string;
  evidenceSummary: string;
  hardwareRevision?: string;
  firmwareVersion?: string;
  softwareVersion?: string;
  reusedKnowledgeRecordIds: string[];
  grantsFutureAuthority: false;
  evidenceState: EvidenceState;
  timestamp: string;
  reviewByIso?: string;
  supersededByRecordId?: string;
}

/**
 * Permission & Authority Reference Log (read-only audit pointer).
 * Historical permission records NEVER independently grant current permission.
 */
export interface AuthorityReferenceRecord {
  referenceId: string;
  subjectId: string;
  targetDeviceOrSystemId: string;
  permissionScopes: string[];
  status: 'granted' | 'expired' | 'revoked' | 'denied';
  expiresAt?: string;
  revokedAt?: string;
  reason?: string;
  sourceSubsystem: 'security_engine' | 'sdim' | 'dacp' | 'eac';
  grantsCurrentPermission: false;
  recordedAt: string;
}

/**
 * 10-step Pre-Operation Knowledge Reuse & Consultation Report.
 */
export interface KnowledgeConsultationResult {
  consultedAt: string;
  deviceRef: string;
  hardwareRevision?: string;
  firmwareVersion?: string;
  knownDevice: boolean;
  matchedEntity?: KnowledgeEntity;
  revisionDriftDetected: boolean;
  revisionDriftNote?: string;
  verifiedCapabilities: string[];
  priorConnections: ConnectionKnowledgeRecord[];
  recommendedConnectionMethod?: {
    method: string;
    transport: string;
    basedOnRecordId: string;
    requiresRevalidation: boolean;
    reason: string;
  };
  priorOperations: {
    succeededCount: number;
    failedCount: number;
    recentFailures: Array<{ operation: string; failureCategory?: string; errorSummary?: string; timestamp: string }>;
    reusableSuccesses: Array<{ operation: string; executionPath: string; timestamp: string }>;
  };
  sharedDeviceCandidates: Array<{
    entityId: string;
    entityName: string;
    sharedOn: string;
    inferredCandidateOnly: true;
    note: string;
  }>;
  disputedOrOutdatedClaims: Array<{ claimId: string; attributeKey: string; state: EvidenceState; value: string }>;
  currentAuthorityCheck: {
    checkedLive: true;
    activeGrantCount: number;
    revokedHistoryCount: number;
    historicalRecordsGrantAuthority: false;
    summary: string;
  };
  revalidationNeeded: boolean;
  revalidationReasons: string[];
  advisoryNextSteps: string[];
}

