import type { Endianness, UbdeFormatId, UbdeIntermediateRepresentation } from './types.js';

export type SemanticClass =
  | 'telemetry'
  | 'command'
  | 'security_material'
  | 'identity'
  | 'permission'
  | 'control_instruction'
  | 'network_frame'
  | 'industrial_frame'
  | 'manifest'
  | 'structured_data'
  | 'media_summary'
  | 'unknown';

export type SemanticFidelityMode = 'lossless' | 'semantically_lossless' | 'controlled_lossy';

export type SemanticCompressionStrategy =
  | 'raw_pass_through'
  | 'lossless_canonical_cbor'
  | 'schema_positional_cbor'
  | 'dictionary_cbor'
  | 'context_delta_cbor'
  | 'semantic_dedup_batch_cbor'
  | 'multihop_dedup_zlib_cbor'
  | 'controlled_lossy_quantized_cbor';

export interface OpaqueUnknownField {
  fieldPath: string;
  fieldId?: number;
  rawHex: string;
  byteOffset?: number;
  byteLength?: number;
  reason: string;
}

export interface NativeBinaryFieldMapping {
  irPath: string;
  byteOffset: number;
  byteLength: number;
  kind: string;
}

export interface SemanticEntityRef {
  entityType: 'device' | 'metric' | 'command' | 'identity' | 'network_endpoint' | 'register' | 'generic';
  label: string;
  path: string;
  valuePreview: string;
  unit?: string;
  provenance: 'verified' | 'inferred';
}

export interface SemanticRelationship {
  subject: string;
  predicate: string;
  object: string;
  provenance: 'verified' | 'inferred';
}

/**
 * Extended Universal Intermediate Representation (UIR) capturing semantic meaning,
 * shared context fingerprint, entities, relationships, opaque unknown fields,
 * native binary byte mappings, and strict verified vs inferred separation.
 */
export interface UbdeSemanticRepresentation {
  uirVersion: '1.0.0';
  uirId: string;
  baseIr: UbdeIntermediateRepresentation;
  semanticClass: SemanticClass;
  integrityCritical: boolean;
  integrityCriticalReasons: string[];
  contextFingerprint: string;
  contextKeys: string[];
  entities: SemanticEntityRef[];
  relationships: SemanticRelationship[];
  opaqueUnknownFields: OpaqueUnknownField[];
  nativeBinaryMappings: NativeBinaryFieldMapping[];
  inferredMetadataNote: string;
  createdAt: string;
}

export interface LossyErrorTolerance {
  /** Maximum allowed absolute error for quantized numeric fields (e.g. 0.05). */
  maxNumericAbsError?: number;
  /** Maximum allowed relative error ratio (e.g. 0.01 = 1%). */
  maxNumericRelError?: number;
  /** Decimal precision for quantization (e.g. 1 or 2 decimal places). */
  quantizeDecimals?: number;
  /** Optional explicitly authorized non-critical fields allowed to be summarized/omitted. */
  omittableFields?: string[];
}

export interface AdaptiveCompressionContext {
  bandwidthKbps?: number;
  latencyMs?: number;
  cpuCapacity?: 'constrained' | 'moderate' | 'high';
  memoryMb?: number;
  powerProfile?: 'critical_battery' | 'battery' | 'mains';
  transportReliability?: 'lossy_radio' | 'intermittent_dtn' | 'reliable_tcp' | 'local_bus';
  hopCount?: number;
  dataCriticality?: 'integrity_critical' | 'operational' | 'telemetry' | 'summary';
  requiredFidelity?: SemanticFidelityMode;
}

export interface AdaptiveStrategyDecision {
  selectedStrategy: SemanticCompressionStrategy;
  effectiveFidelity: SemanticFidelityMode;
  useSecondaryZlib: boolean;
  estimatedHopSavingsPct: number;
  rationale: string[];
}

export interface SemanticCompressRequest {
  /** Single IR/object or an array of homogeneous/heterogeneous items for batch semantic deduplication. */
  input: UbdeIntermediateRepresentation | Record<string, unknown> | Array<UbdeIntermediateRepresentation | Record<string, unknown>>;
  sourceFormat?: UbdeFormatId;
  schemaId?: string;
  contextChannelId?: string;
  fidelityMode?: SemanticFidelityMode;
  preferredStrategy?: SemanticCompressionStrategy;
  /** Required to be explicitly true when fidelityMode === 'controlled_lossy'. */
  lossyPolicyAuthorized?: boolean;
  errorTolerance?: LossyErrorTolerance;
  adaptiveContext?: AdaptiveCompressionContext;
}

export interface SemanticContextRecord {
  contextId: string;
  channelId: string;
  contextFingerprint: string;
  keys: string[];
  staticFields: Record<string, unknown>;
  dictionary: string[];
  schemaId?: string;
  lastBaseline?: Record<string, unknown>;
  lastBaselineSha256?: string;
  usageCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface SemanticCompressionMetrics {
  originalBytes: number;
  compressedBytes: number;
  compressionRatio: number;
  spaceSavingsPct: number;
  deduplicatedItemsCount: number;
  deltaFieldsSent?: number;
  dictionaryEntriesUsed: number;
  hopCount: number;
  estimatedTotalHopBytesSaved: number;
  encodeMs: number;
  reconstructionVerified: boolean;
  maxObservedAbsError: number;
  withinDeclaredTolerance: boolean;
}

export interface SemanticCompressResult {
  ok: boolean;
  packetId: string;
  strategyUsed: SemanticCompressionStrategy;
  effectiveFidelity: SemanticFidelityMode;
  integrityCritical: boolean;
  contextId?: string;
  compressedHex?: string;
  compressedBase64?: string;
  compressedSha256?: string;
  uir?: UbdeSemanticRepresentation;
  adaptiveDecision?: AdaptiveStrategyDecision;
  metrics: SemanticCompressionMetrics;
  warnings: string[];
  error?: { code: string; message: string };
}

export interface SemanticDecompressResult {
  ok: boolean;
  strategyUsed?: SemanticCompressionStrategy;
  fidelityMode?: SemanticFidelityMode;
  contextId?: string;
  reconstructed: unknown;
  opaqueUnknownFields: OpaqueUnknownField[];
  integrityVerified: boolean;
  decodeMs: number;
  warnings: string[];
  error?: { code: string; message: string };
}

export type ProvisionalCodecStatus = 'provisional_inferred' | 'verified' | 'rejected';

export interface ProvisionalFieldLayout {
  name: string;
  offset: number;
  length: number;
  type: 'uint8' | 'uint16' | 'uint32' | 'int16' | 'int32' | 'float32' | 'float64' | 'ascii' | 'bytes';
  endianness: Endianness;
  role: 'magic' | 'counter' | 'timestamp' | 'metric' | 'flags' | 'checksum' | 'opaque_unknown' | 'data';
}

export interface ProvisionalCodecCandidate {
  candidateId: string;
  formatId: string;
  name: string;
  status: ProvisionalCodecStatus;
  verificationNote: string;
  inferredFrom: 'structural_analysis' | 'differential_analysis' | 'transform_discovery';
  transformChain?: Array<{ kind: 'xor_byte' | 'add_mod256' | 'rol_bits' | 'reverse_bits'; param: number }>;
  innerFormat?: UbdeFormatId;
  fixedFields?: ProvisionalFieldLayout[];
  trailingChecksumAlgorithm?: 'crc8' | 'crc16_modbus' | 'crc16_ccitt' | 'crc32' | 'xor8';
  testVectors: Array<{ rawHex: string; expectedDecoded: Record<string, unknown> }>;
  conformanceReport?: {
    testedAt: string;
    vectorsPassed: number;
    vectorsTotal: number;
    roundTripVerified: boolean;
    malformedSafe: boolean;
    unknownFieldsPreserved: boolean;
    issues: string[];
  };
  createdAt: string;
  promotedAt?: string;
}
