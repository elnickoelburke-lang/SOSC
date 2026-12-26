import type { InspectedBinaryHeader } from '../umade/binary-inspector.js';
import type { UnknownProtocolStructuralProfile } from '../upf/types.js';

export type Endianness = 'BE' | 'LE';

export type UbdeBuiltInFormatId =
  | 'cbor'
  | 'msgpack'
  | 'protobuf'
  | 'tlv'
  | 'asn1_der'
  | 'json'
  | 'network_packet'
  | 'industrial_modbus'
  | 'udca_manifest'
  | 'executable_header'
  | 'unknown';

export type UbdeFormatId = UbdeBuiltInFormatId | (string & {});

export type UbdeIrValueKind =
  | 'null'
  | 'boolean'
  | 'integer'
  | 'bigint'
  | 'float'
  | 'string'
  | 'bytes'
  | 'array'
  | 'map'
  | 'oid'
  | 'tagged';

export interface UbdeIrNode {
  kind: UbdeIrValueKind;
  value?: null | boolean | number | string;
  /** Hex-encoded raw bytes when kind === 'bytes' or bigint decimal string when kind === 'bigint'. */
  hex?: string;
  tag?: number | string;
  semanticType?: string;
  fieldId?: number;
  items?: UbdeIrNode[];
  entries?: Array<{ key: string; fieldId?: number; value: UbdeIrNode; semanticType?: string }>;
  byteOffset?: number;
  byteLength?: number;
}

export interface UbdeProvenance {
  sourceFormat: UbdeFormatId;
  sourceProtocol?: string;
  sourceDeviceId?: string;
  sourceSha256: string;
  sourceByteLength: number;
  decodedAt: string;
  schemaId?: string;
  endianness?: Endianness;
  lossless: boolean;
  warnings: string[];
}

/**
 * Normalized Intermediate Representation (IR) for device-agnostic binary coordination.
 * Preserves typed values, byte-level metadata, provenance, and lossless/lossy warnings
 * so UBDE never guesses semantics across incompatible protocols.
 */
export interface UbdeIntermediateRepresentation {
  irVersion: '1.0.0';
  irId: string;
  root: UbdeIrNode;
  plainValue: unknown;
  provenance: UbdeProvenance;
  integrity?: UbdeIntegrityReport;
}

export interface UbdeSecurityLimits {
  maxInputBytes: number;
  maxOutputBytes: number;
  maxNestingDepth: number;
  maxCollectionItems: number;
  maxDecompressionRatio: number;
  maxDecompressedBytes: number;
  maxStreamBufferBytes: number;
  maxFramesPerChunk: number;
}

export const DEFAULT_UBDE_SECURITY_LIMITS: Readonly<UbdeSecurityLimits> = Object.freeze({
  maxInputBytes: 4 * 1024 * 1024, // 4 MiB default per decode/encode call
  maxOutputBytes: 4 * 1024 * 1024,
  maxNestingDepth: 32,
  maxCollectionItems: 10_000,
  maxDecompressionRatio: 20,
  maxDecompressedBytes: 8 * 1024 * 1024,
  maxStreamBufferBytes: 2 * 1024 * 1024,
  maxFramesPerChunk: 256,
});

export type UbdeChecksumAlgorithm =
  | 'crc8'
  | 'crc16_modbus'
  | 'crc16_ccitt'
  | 'crc32'
  | 'adler32'
  | 'xor8'
  | 'ipv4_header'
  | 'profibus_fcs';

export interface UbdeIntegrityReport {
  sha256: string;
  sha512?: string;
  byteLength: number;
  checksumAlgorithm?: UbdeChecksumAlgorithm;
  computedChecksumHex?: string;
  expectedChecksumHex?: string;
  checksumValid?: boolean;
  hmacValid?: boolean;
  signatureValid?: boolean;
  verified: boolean;
  issues: string[];
}

export interface UbdeBitFieldSpec {
  name: string;
  bitOffset: number;
  bitLength: number;
  signed?: boolean;
  description?: string;
}

export interface UbdeSchemaField {
  name: string;
  fieldId?: number;
  type: 'uint8' | 'uint16' | 'uint32' | 'int8' | 'int16' | 'int32' | 'float32' | 'float64' | 'bool' | 'string' | 'bytes' | 'varint' | 'sint' | 'message';
  required?: boolean;
  endianness?: Endianness;
  lengthBytes?: number;
  semanticUnit?: string;
  nestedSchemaId?: string;
  bitFields?: UbdeBitFieldSpec[];
}

export interface UbdeBinarySchema {
  schemaId: string;
  name: string;
  version: string;
  format: UbdeFormatId;
  endianness: Endianness;
  description: string;
  fields: UbdeSchemaField[];
  registeredAt: string;
  builtIn?: boolean;
}

export interface UbdeRecognitionCandidate {
  format: UbdeFormatId;
  confidence: number;
  reason: string;
  protocolHint?: string;
}

export interface UbdeFormatRecognitionResult {
  detectedFormat: UbdeFormatId;
  confidence: number;
  isUnknown: boolean;
  byteLength: number;
  sha256: string;
  candidates: UbdeRecognitionCandidate[];
  executableHeader?: InspectedBinaryHeader;
  unknownProfile?: UnknownProtocolStructuralProfile;
  safetyNote: string;
}

export interface UbdeDecodeOptions {
  format?: UbdeFormatId;
  schemaId?: string;
  schema?: UbdeBinarySchema;
  endianness?: Endianness;
  sourceDeviceId?: string;
  sourceProtocol?: string;
  limits?: Partial<UbdeSecurityLimits>;
  tlvTagBytes?: 1 | 2;
  tlvLengthBytes?: 1 | 2 | 4;
  tlvBerMode?: boolean;
  verifyChecksum?: {
    algorithm: UbdeChecksumAlgorithm;
    trailingBytes?: number;
    expectedHex?: string;
  };
}

export interface UbdeEncodeOptions {
  format: UbdeFormatId;
  schemaId?: string;
  schema?: UbdeBinarySchema;
  endianness?: Endianness;
  limits?: Partial<UbdeSecurityLimits>;
  tlvTagBytes?: 1 | 2;
  tlvLengthBytes?: 1 | 2 | 4;
  tlvBerMode?: boolean;
  appendChecksum?: UbdeChecksumAlgorithm;
  canonical?: boolean;
}

export interface UbdeDecodeResult {
  ok: boolean;
  format: UbdeFormatId;
  ir?: UbdeIntermediateRepresentation;
  recognition?: UbdeFormatRecognitionResult;
  integrity: UbdeIntegrityReport;
  durationMs: number;
  error?: { code: string; message: string };
}

export interface UbdeEncodeResult {
  ok: boolean;
  format: UbdeFormatId;
  buffer?: Buffer;
  hex?: string;
  base64?: string;
  byteLength: number;
  integrity?: UbdeIntegrityReport;
  warnings: string[];
  durationMs: number;
  error?: { code: string; message: string };
}

export interface UbdeTranslationRequest {
  rawBuffer: Buffer;
  sourceFormat?: UbdeFormatId;
  targetFormat: UbdeFormatId;
  sourceSchemaId?: string;
  targetSchemaId?: string;
  sourceDeviceId?: string;
  targetSystemId?: string;
  actorId?: string;
  endianness?: Endianness;
  targetEndianness?: Endianness;
  verifyChecksum?: UbdeDecodeOptions['verifyChecksum'];
  appendChecksum?: UbdeChecksumAlgorithm;
  limits?: Partial<UbdeSecurityLimits>;
  /** When true, transmits translated bytes via authorized SoSC connector (enforcing SecurityEngine + URAL). */
  transmit?: boolean;
  targetOperationId?: string;
}

export interface UbdeTranslationRecord {
  translationId: string;
  createdAt: string;
  sourceFormat: UbdeFormatId;
  targetFormat: UbdeFormatId;
  sourceBytes: number;
  targetBytes: number;
  sourceSha256: string;
  targetSha256?: string;
  status:
    | 'translated'
    | 'translated_and_transmitted'
    | 'rejected_unknown_source'
    | 'rejected_validation'
    | 'rejected_authorization'
    | 'rejected_arbitration'
    | 'failed';
  lossless: boolean;
  warnings: string[];
  ir?: UbdeIntermediateRepresentation;
  outputHex?: string;
  outputBase64?: string;
  outputIntegrity?: UbdeIntegrityReport;
  transmissionResult?: {
    targetSystemId: string;
    operationId: string;
    leaseId?: string;
    verified: boolean;
    detail: string;
  };
  durationMs: number;
  error?: { code: string; message: string };
}

export interface UbdeCodecPlugin {
  readonly formatId: UbdeFormatId;
  readonly name: string;
  readonly spec: string;
  readonly supportsEncode: boolean;
  readonly supportsDecode: boolean;
  readonly supportsStreaming?: boolean;
  readonly builtIn?: boolean;
  detect?(buf: Buffer, limits: UbdeSecurityLimits): UbdeRecognitionCandidate | null;
  decode(buf: Buffer, options: UbdeDecodeOptions, limits: UbdeSecurityLimits): {
    root: UbdeIrNode;
    plainValue: unknown;
    lossless: boolean;
    warnings: string[];
    protocolHint?: string;
  };
  encode(
    input: UbdeIntermediateRepresentation | unknown,
    options: UbdeEncodeOptions,
    limits: UbdeSecurityLimits
  ): {
    buffer: Buffer;
    warnings: string[];
  };
}

export type UbdeFramingMode =
  | 'length_prefix_u16be'
  | 'length_prefix_u16le'
  | 'length_prefix_u32be'
  | 'length_prefix_u32le'
  | 'length_prefix_varint'
  | 'delimiter'
  | 'hdlc_7e'
  | 'cobs'
  | 'fixed_size';

export interface UbdeFramingConfig {
  mode: UbdeFramingMode;
  delimiterHex?: string;
  fixedSizeBytes?: number;
  maxFrameBytes?: number;
  maxBufferBytes?: number;
  includeLengthPrefixInLength?: boolean;
}

export interface UbdeStreamMonitorSnapshot {
  streamId: string;
  framingMode: UbdeFramingMode;
  targetFormat?: UbdeFormatId;
  bytesIngested: number;
  framesAssembled: number;
  framesDecoded: number;
  decodeErrors: number;
  bufferedBytes: number;
  createdAt: string;
  lastActivityAt: string;
}
