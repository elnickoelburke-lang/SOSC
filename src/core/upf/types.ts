import { TransportProtocol } from '../messaging/types.js';

export type OsiLayerNumber = 1 | 2 | 3 | 4 | 5 | 6 | 7;

export type ProtocolImplementationStatus =
  | 'implemented_active'
  | 'decoder_encoder_ready'
  | 'android_native_adapter'
  | 'hardware_driver_required'
  | 'missing';

export interface ProtocolCoverageEntry {
  protocolId: string;
  name: string;
  osiLayer: OsiLayerNumber;
  osiLayerName: string;
  spannedLayers?: OsiLayerNumber[];
  status: ProtocolImplementationStatus;
  canReceive: boolean;
  canTransmit: boolean;
  canTranslate: boolean;
  requiresAndroidNative: boolean;
  requiresAdditionalHardware: boolean;
  evidenceSource: string;
  limitations: string;
}

export interface SevenLayerCoverageMatrix {
  generatedAt: string;
  totalProtocolsTracked: number;
  summaryByStatus: Record<ProtocolImplementationStatus, number>;
  layers: Array<{
    layer: OsiLayerNumber;
    name: string;
    implementedCount: number;
    decoderReadyCount: number;
    hardwareOrAndroidOnlyCount: number;
    missingCount: number;
    protocols: ProtocolCoverageEntry[];
  }>;
}

export interface RawInboundFrame {
  frameId?: string;
  rawBytes: Buffer;
  sourceDeviceId?: string;
  sourceTransportHint?: string;
  expectedProtocolId?: string;
  receivedAt?: string;
}

export interface DecodedProtocolFrame {
  identified: boolean;
  protocolId: string; // 'unknown' when unrecognized
  protocolName: string;
  osiLayer: OsiLayerNumber;
  spannedLayers: OsiLayerNumber[];
  protocolVersion: string;
  confidence: number; // 0.0 to 1.0 (0 for unknown)
  framingType: string;
  encoding: 'binary' | 'text' | 'json' | 'xml' | 'tlv' | 'mixed';
  checksumValid?: boolean;
  fields: Record<string, unknown>;
  payloadBytesHex: string;
  inferredCapabilities: string[];
  requiredPermissions: string[];
  hardwareRequirementNote: string;
}

export interface UniversalNormalizedMessage {
  universalId: string;
  timestamp: string;
  sourceDeviceId: string;
  sourceProtocolId: string;
  sourceOsiLayer: OsiLayerNumber;
  messageClass: 'telemetry' | 'command' | 'event' | 'discovery' | 'security_apdu' | 'state' | 'unknown_raw';
  topicOrTarget: string;
  action: string;
  attributes: Record<string, unknown>;
  payloadUtf8?: string;
  payloadHex: string;
  confidence: number;
  verifiedStructure: boolean;
}

export interface UnknownProtocolStructuralProfile {
  sampleId: string;
  capturedAt: string;
  sourceDeviceId: string;
  byteLength: number;
  magicPrefixHex: string;
  printableAsciiRatio: number;
  shannonEntropyBits: number;
  detectedDelimiters: string[];
  candidateLengthPrefix?: { offset: number; encoding: 'uint8' | 'uint16be' | 'uint16le'; value: number };
  candidateChecksum?: { kind: 'crc16_modbus' | 'xor8'; valid: boolean };
  honestAssessment: string;
}

export interface CustomBinaryFieldSpec {
  name: string;
  offset: number;
  type: 'uint8' | 'uint16be' | 'uint16le' | 'uint32be' | 'utf8' | 'hex';
  length?: number;
}

export interface CustomBinaryProtocolSpec {
  protocolId: string;
  name: string;
  version: string;
  osiLayer: OsiLayerNumber;
  magicHex: string;
  minLength: number;
  checksum?: 'none' | 'xor8' | 'crc16_modbus';
  messageClass: UniversalNormalizedMessage['messageClass'];
  fields: CustomBinaryFieldSpec[];
  declaredCapabilities: string[];
  requiredPermissions: string[];
  description: string;
  registeredBy?: string;
  registeredAt?: string;
}

export interface ProtocolReceiverAdapter {
  readonly protocolId: string;
  readonly name: string;
  readonly osiLayer: OsiLayerNumber;
  readonly spannedLayers: OsiLayerNumber[];
  readonly version: string;
  readonly supportsEncode: boolean;
  readonly declaredCapabilities: string[];
  readonly requiredPermissions: string[];
  readonly hardwareRequirementNote: string;
  readonly customRegistered?: boolean;
  detectAndDecode(raw: Buffer): DecodedProtocolFrame | null;
  encodeFromUniversal?(msg: UniversalNormalizedMessage): Buffer;
}

export interface CrossLayerPathwayStep {
  layer: OsiLayerNumber;
  layerName: string;
  protocol: string;
  role: string;
  activeInRuntime: boolean;
  note: string;
}

export interface ProtocolTranslationResult {
  translationId: string;
  timestamp: string;
  succeeded: boolean;
  sourceProtocolId: string;
  targetProtocolId: string;
  normalized: UniversalNormalizedMessage;
  encodedTargetHex?: string;
  encodedTargetUtf8Preview?: string;
  encodedByteLength: number;
  crossLayerPathway: CrossLayerPathwayStep[];
  securityCheck: {
    enforced: boolean;
    allowed: boolean;
    reason: string;
  };
  dispatchedOverBus?: {
    transport: TransportProtocol;
    receiptId?: string;
    status: string;
  };
  error?: string;
}

export interface ProtocolReceiveOutcome {
  frameId: string;
  receivedAt: string;
  identified: boolean;
  decoded: DecodedProtocolFrame;
  normalized: UniversalNormalizedMessage;
  unknownProfile?: UnknownProtocolStructuralProfile;
  candidateMatches: Array<{ protocolId: string; confidence: number }>;
}
