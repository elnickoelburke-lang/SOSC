import crypto from 'node:crypto';
import zlib from 'node:zlib';
import type { StorageAdapter } from '../storage/storage.js';
import { safeDecompress } from './framing.js';
import { analyzeStatisticalEntropy, analyzeStructuralIntelligence } from './structural-intelligence.js';
import { DEFAULT_UBDE_SECURITY_LIMITS, UbdeSecurityLimits } from './types.js';

const SRCE_CONCEPTS_NS = 'srce_shared_concepts';
const SRCE_ENTRIES_NS = 'srce_registry_entries';

// ============================================================================
// 5-LAYER SHARED SEMANTIC REPRESENTATION & COMPRESSION ENGINE (SRCE)
// + UNIVERSAL LANGUAGE & ENCODING REGISTRY (ULER)
// ============================================================================

export type SrceKnowledgeDomain =
  | 'protocol_spec'
  | 'encoding_spec'
  | 'binary_sample'
  | 'device_capability'
  | 'binary_discovery'
  | 'communication_history'
  | 'intelligence_context'
  | 'knowledge_graph';

export type SrceConceptCategory =
  | 'header_structure'
  | 'length_field'
  | 'checksum_integrity'
  | 'data_type'
  | 'endianness'
  | 'addressing'
  | 'error_handling'
  | 'message_boundary'
  | 'capability_pattern'
  | 'security_boundary';

export type SrceResolutionLevel = 1 | 2 | 3 | 4;

export type SrceAdaptiveCompressionMethod =
  | 'concept_ref_dedup_only'
  | 'concept_ref_plus_deflate'
  | 'lossless_raw_deflate'
  | 'lossless_raw_uncompressed';

/**
 * Shared reusable semantic concept stored ONCE and referenced across any number
 * of protocol specs, encodings, device capabilities, and binary discoveries.
 */
export interface SrceSharedConcept {
  conceptId: string;
  category: SrceConceptCategory;
  name: string;
  canonicalDefinition: string;
  structuralTraits: Record<string, string | number | boolean>;
  referenceCount: number;
  referencedByEntryIds: string[];
  createdAt: string;
  updatedAt: string;
}

/**
 * Multi-resolution knowledge record stored in the Universal Language & Encoding Registry.
 * Preserves ALL 5 SRCE layers while guaranteeing lossless Layer-4 raw evidence retention.
 */
export interface SrceRegistryEntry {
  entryId: string;
  title: string;
  domain: SrceKnowledgeDomain;
  createdAt: string;
  updatedAt: string;
  sourceRef?: string;
  tags: string[];

  /** Level 1: Compact semantic summary (~50-200B) for fast Central Intelligence triage */
  level1Summary: {
    domain: SrceKnowledgeDomain;
    title: string;
    conceptIds: string[];
    fingerprint: string;
    keyAttributes: Record<string, string | number | boolean>;
  };

  /** Level 2: Structural representation (field graph, concept bindings, structural traits) */
  level2Structural: {
    conceptBindings: Array<{ conceptId: string; role: string; offsetOrPath?: string }>;
    extractedFields: Array<{ name: string; type: string; endianness?: string; offset?: number; length?: number }>;
    relationships: Array<{ subject: string; predicate: string; object: string }>;
    endianness?: string;
    checksumAlgorithms: string[];
    framingMechanisms: string[];
  };

  /** Level 3: Detailed technical specification (compressed JSON stored losslessly) */
  level3SpecCompressedBase64: string;
  level3SpecRawBytes: number;
  level3SpecCompressedBytes: number;

  /**
   * Level 4: Original raw evidence (bytes or original specification JSON).
   * ALWAYS preserved losslessly with SHA-256 verification so semantic abstraction
   * NEVER destroys or overwrites original evidence!
   */
  level4RawEvidence: {
    mediaType: 'application/octet-stream' | 'application/json' | 'text/plain';
    originalSha256: string;
    originalByteLength: number;
    compressionMethod: SrceAdaptiveCompressionMethod;
    storedPayloadBase64: string;
    storedByteLength: number;
  };

  compressionMetrics: {
    strategyChosen: SrceAdaptiveCompressionMethod;
    strategyRationale: string;
    rawTotalBytes: number;
    srceStoredBytes: number;
    dedupSavedBytesEstimate: number;
    compressionRatio: number;
  };
}

export interface SrceRegisterInput {
  entryId?: string;
  title: string;
  domain: SrceKnowledgeDomain;
  sourceRef?: string;
  tags?: string[];
  /** Raw bytes (for binary samples/frames) OR structured technical specification object */
  rawBytes?: Buffer;
  specification?: Record<string, unknown>;
  /** Optional explicit structural hints to bind shared concepts immediately */
  hints?: {
    endianness?: 'BE' | 'LE' | 'mixed';
    checksumAlgorithms?: string[];
    framingMechanisms?: string[];
    dataTypes?: string[];
    addressingScheme?: string;
    errorHandling?: string;
    extractedFields?: Array<{ name: string; type: string; endianness?: string; offset?: number; length?: number }>;
  };
}

export interface SrceReconstructionResult {
  entryId: string;
  resolutionLevel: SrceResolutionLevel;
  reconstructedAt: string;
  retrievalDurationMs: number;
  verifiedSha256?: boolean;
  data: unknown;
  resolvedConcepts: SrceSharedConcept[];
}

export interface SrceRecognitionMatch {
  entryId: string;
  title: string;
  domain: SrceKnowledgeDomain;
  sharedConceptIds: string[];
  similarityScore: number;
  reason: string;
}

export interface SrceBenchmarkReport {
  benchmarkedAt: string;
  entryCount: number;
  sharedConceptCount: number;
  totalConceptReferences: number;
  storageComparison: {
    uncompressedRawBytes: number;
    conventionalGzipBytes: number;
    srceLevel1IndexBytes: number;
    srceTotalMultiResolutionBytes: number;
    srceDeduplicatedSemanticBytes: number;
    srceVsUncompressedRatio: number;
    srceLevel1VsUncompressedRatio: number;
    srceVsGzipSemanticRatio: number;
  };
  retrievalLatencyMs: {
    level1AvgMs: number;
    level2AvgMs: number;
    level3AvgMs: number;
    level4LosslessAvgMs: number;
  };
  reconstructionAccuracy: {
    entriesTested: number;
    sha256VerifiedExactCount: number;
    accuracyRatio: number;
  };
  memoryFootprintKb: number;
}

// Built-in canonical shared concepts across protocols, encodings, and SoSC subsystems
const BUILT_IN_SHARED_CONCEPTS: Array<Omit<SrceSharedConcept, 'referenceCount' | 'referencedByEntryIds' | 'createdAt' | 'updatedAt'>> = [
  {
    conceptId: 'concept:endianness.big_endian',
    category: 'endianness',
    name: 'Network Byte Order (Big-Endian)',
    canonicalDefinition: 'Most significant byte transmitted first; standard across IPv4/TCP/UDP, ASN.1 DER, CBOR, Modbus registers.',
    structuralTraits: { byteOrder: 'BE', networkOrder: true },
  },
  {
    conceptId: 'concept:endianness.little_endian',
    category: 'endianness',
    name: 'Host Little-Endian Byte Order',
    canonicalDefinition: 'Least significant byte stored/transmitted first; standard on x86-64/ARM64 hosts, Protobuf fixed32/64, Modbus RTU CRC-16.',
    structuralTraits: { byteOrder: 'LE', hostCommon: true },
  },
  {
    conceptId: 'concept:framing.length_prefixed',
    category: 'length_field',
    name: 'Explicit Length-Prefixed Framing',
    canonicalDefinition: 'Fixed-width or variable-length integer preceding payload bytes declaring exact byte length.',
    structuralTraits: { selfDelimiting: true, supportsStreaming: true },
  },
  {
    conceptId: 'concept:framing.tlv_hierarchical',
    category: 'header_structure',
    name: 'Tag-Length-Value (TLV / BER / DER)',
    canonicalDefinition: 'Self-describing triplet of type/tag identifier, payload byte length, and value octets supporting nested structures.',
    structuralTraits: { selfDescribing: true, extensible: true },
  },
  {
    conceptId: 'concept:framing.varint_leb128',
    category: 'data_type',
    name: 'MSB-Continuation Variable-Length Integer (LEB128 / ZigZag)',
    canonicalDefinition: '7-bit payload groups with bit 7 continuation flag enabling compact unsigned and ZigZag-encoded signed integers.',
    structuralTraits: { variableWidth: true, continuationBit: 7 },
  },
  {
    conceptId: 'concept:integrity.crc16_modbus',
    category: 'checksum_integrity',
    name: 'CRC-16/MODBUS (Poly 0xA001, Init 0xFFFF, LE)',
    canonicalDefinition: 'Reflected 16-bit cyclic redundancy check appended little-endian for industrial serial frame integrity.',
    structuralTraits: { widthBytes: 2, polynomial: '0xA001', endianness: 'LE' },
  },
  {
    conceptId: 'concept:integrity.crc32_ieee',
    category: 'checksum_integrity',
    name: 'CRC-32 IEEE 802.3 (Poly 0xEDB88320)',
    canonicalDefinition: '32-bit cyclic redundancy check widely used in Ethernet, gzip, PNG, and binary telemetry trailers.',
    structuralTraits: { widthBytes: 4, polynomial: '0xEDB88320' },
  },
  {
    conceptId: 'concept:integrity.rfc1071_ones_complement',
    category: 'checksum_integrity',
    name: 'RFC 1071 Internet Ones-Complement Checksum',
    canonicalDefinition: '16-bit ones-complement sum used for IPv4, UDP, and TCP header integrity validation.',
    structuralTraits: { widthBytes: 2, rfc: 1071 },
  },
  {
    conceptId: 'concept:integrity.ed25519_signature',
    category: 'security_boundary',
    name: 'Ed25519 Cryptographic Identity Signature',
    canonicalDefinition: 'Curve25519 EdDSA detached signature verifying canonical payload integrity and node authenticity (UDCA/SDIM).',
    structuralTraits: { signatureBytes: 64, integrityCritical: true },
  },
  {
    conceptId: 'concept:datatype.ieee754_floating_point',
    category: 'data_type',
    name: 'IEEE 754 Binary Floating-Point (Half/Single/Double)',
    canonicalDefinition: 'Standard sign-exponent-mantissa representation for binary16, binary32, and binary64 real values.',
    structuralTraits: { supportsHalf: true, supportsSingle: true, supportsDouble: true },
  },
  {
    conceptId: 'concept:addressing.slave_unit_id',
    category: 'addressing',
    name: '1-Byte Device / Unit / Slave Addressing',
    canonicalDefinition: 'Leading 8-bit address field routing frames to broadcast (0) or unicast (1..247) industrial endpoints.',
    structuralTraits: { widthBytes: 1, broadcastAddr: 0, maxUnicast: 247 },
  },
  {
    conceptId: 'concept:error.exception_high_bit',
    category: 'error_handling',
    name: 'Function-Code High-Bit Exception Flag (0x80)',
    canonicalDefinition: 'Setting bit 7 of a command/function byte signals an error response followed by an exception code.',
    structuralTraits: { exceptionMask: '0x80' },
  },
  {
    conceptId: 'concept:boundary.delimiter_framing',
    category: 'message_boundary',
    name: 'Sentinel / Delimiter / COBS / HDLC Framing',
    canonicalDefinition: 'Byte-stuffed or sentinel-delimited stream boundaries enabling recovery from fragmented transport chunks.',
    structuralTraits: { streamResync: true },
  },
  {
    conceptId: 'concept:capability.usic_contract_bound',
    category: 'capability_pattern',
    name: 'USIC Capability & Permission-Scoped Operation',
    canonicalDefinition: 'SoSC standardized device/service capability bound to SecurityEngine scopes and URAL resource leases.',
    structuralTraits: { requiresAuthorization: true, requiresArbitration: true },
  },
];

/**
 * Shared 5-Layer Semantic Representation & Compression Engine (SRCE) +
 * Universal Language & Encoding Registry (ULER).
 */
export class SemanticRegistryCompressionService {
  private readonly concepts = new Map<string, SrceSharedConcept>();
  private readonly entries = new Map<string, SrceRegistryEntry>();
  private readonly securityLimits: UbdeSecurityLimits;

  constructor(
    private readonly storage?: StorageAdapter,
    limits: Partial<UbdeSecurityLimits> = {}
  ) {
    this.securityLimits = { ...DEFAULT_UBDE_SECURITY_LIMITS, ...limits };
    this.seedBuiltInConcepts();
    this.seedBuiltInLanguageRegistry();
  }

  private seedBuiltInConcepts(): void {
    const now = new Date().toISOString();
    for (const c of BUILT_IN_SHARED_CONCEPTS) {
      if (!this.concepts.has(c.conceptId)) {
        this.concepts.set(c.conceptId, {
          ...c,
          referenceCount: 0,
          referencedByEntryIds: [],
          createdAt: now,
          updatedAt: now,
        });
      }
    }
  }

  private seedBuiltInLanguageRegistry(): void {
    const builtInSpecs: SrceRegisterInput[] = [
      {
        entryId: 'uler:encoding:cbor',
        title: 'CBOR (RFC 8949)',
        domain: 'encoding_spec',
        sourceRef: 'ubde.builtin.cbor',
        tags: ['rfc8949', 'binary', 'self-describing', 'iot'],
        specification: {
          formatId: 'cbor',
          rfc: 'RFC 8949',
          endianness: 'BE',
          majorTypes: 8,
          supportsFloats: ['float16', 'float32', 'float64'],
          canonicalOrder: true,
        },
        hints: {
          endianness: 'BE',
          framingMechanisms: ['length_prefixed'],
          dataTypes: ['ieee754_floating_point', 'integer', 'map', 'array', 'bytes'],
        },
      },
      {
        entryId: 'uler:encoding:msgpack',
        title: 'MessagePack',
        domain: 'encoding_spec',
        sourceRef: 'ubde.builtin.msgpack',
        tags: ['msgpack', 'binary', 'compact'],
        specification: {
          formatId: 'msgpack',
          endianness: 'BE',
          supportsExt: true,
          supportsFloats: ['float32', 'float64'],
        },
        hints: {
          endianness: 'BE',
          framingMechanisms: ['length_prefixed'],
          dataTypes: ['ieee754_floating_point', 'integer', 'map', 'array', 'bytes'],
        },
      },
      {
        entryId: 'uler:encoding:protobuf',
        title: 'Protocol Buffers Wire v3',
        domain: 'encoding_spec',
        sourceRef: 'ubde.builtin.protobuf',
        tags: ['protobuf', 'varint', 'schema', 'rpc'],
        specification: {
          formatId: 'protobuf',
          endianness: 'LE',
          wireTypes: [0, 1, 2, 5],
          varint: 'LEB128/ZigZag',
        },
        hints: {
          endianness: 'LE',
          framingMechanisms: ['length_prefixed'],
          dataTypes: ['varint_leb128', 'ieee754_floating_point'],
        },
      },
      {
        entryId: 'uler:encoding:asn1_der',
        title: 'ASN.1 DER (ITU-T X.690)',
        domain: 'encoding_spec',
        sourceRef: 'ubde.builtin.asn1_der',
        tags: ['x690', 'pki', 'certificates', 'tlv'],
        specification: {
          formatId: 'asn1_der',
          standard: 'ITU-T X.690',
          endianness: 'BE',
          definiteLengthOnly: true,
        },
        hints: {
          endianness: 'BE',
          framingMechanisms: ['tlv_hierarchical', 'length_prefixed'],
        },
      },
      {
        entryId: 'uler:protocol:modbus_rtu',
        title: 'Industrial Modbus RTU / TCP',
        domain: 'protocol_spec',
        sourceRef: 'ubde.builtin.industrial_modbus',
        tags: ['industrial', 'scada', 'serial', 'plc'],
        specification: {
          formatId: 'industrial_modbus',
          addressRange: '0..247',
          crc: 'crc16_modbus_le',
          registersEndianness: 'BE',
          exceptionMask: '0x80',
        },
        hints: {
          endianness: 'BE',
          checksumAlgorithms: ['crc16_modbus'],
          addressingScheme: 'slave_unit_id',
          errorHandling: 'exception_high_bit',
          framingMechanisms: ['length_prefixed'],
        },
      },
      {
        entryId: 'uler:protocol:ipv4_udp_tcp',
        title: 'IPv4 / UDP / TCP Network Packet',
        domain: 'protocol_spec',
        sourceRef: 'ubde.builtin.network_packet',
        tags: ['rfc791', 'rfc768', 'rfc793', 'network'],
        specification: {
          formatId: 'network_packet',
          endianness: 'BE',
          headerChecksum: 'rfc1071',
          bitFields: ['version:4', 'ihl:4', 'dscp:6', 'ecn:2', 'flags:3', 'fragmentOffset:13'],
        },
        hints: {
          endianness: 'BE',
          checksumAlgorithms: ['rfc1071_ones_complement'],
          framingMechanisms: ['length_prefixed'],
        },
      },
      {
        entryId: 'uler:protocol:udca_manifest',
        title: 'SoSC UDCA Signed Capability Manifest',
        domain: 'protocol_spec',
        sourceRef: 'ubde.builtin.udca_manifest',
        tags: ['sosc', 'udca', 'ed25519', 'manifest'],
        specification: {
          formatId: 'udca_manifest',
          encodings: ['json', 'cbor'],
          signature: 'Ed25519',
          integrityCritical: true,
        },
        hints: {
          endianness: 'BE',
          checksumAlgorithms: ['ed25519_signature'],
          framingMechanisms: ['length_prefixed'],
        },
      },
    ];

    for (const spec of builtInSpecs) {
      if (!this.entries.has(spec.entryId!)) {
        this.registerEntrySync(spec);
      }
    }
  }

  async hydrate(): Promise<void> {
    if (!this.storage) return;
    const savedConcepts = await this.storage.list<SrceSharedConcept>(SRCE_CONCEPTS_NS);
    for (const c of savedConcepts) {
      if (c?.conceptId) this.concepts.set(c.conceptId, c);
    }
    const savedEntries = await this.storage.list<SrceRegistryEntry>(SRCE_ENTRIES_NS);
    for (const e of savedEntries) {
      if (e?.entryId) this.entries.set(e.entryId, e);
    }
    this.seedBuiltInConcepts();
    this.seedBuiltInLanguageRegistry();
  }

  /**
   * Registers or updates an entry through all 5 SRCE layers:
   * 1. Raw Knowledge (lossless SHA-256 preserved)
   * 2. Structural Extraction
   * 3. Shared Semantic Concept Extraction & Deduplication
   * 4. Multi-Resolution & Adaptive Compression
   * 5. Verified Reconstruction readiness
   */
  async registerKnowledge(input: SrceRegisterInput): Promise<SrceRegistryEntry> {
    const entry = this.registerEntrySync(input);
    if (this.storage) {
      await this.storage.set(SRCE_ENTRIES_NS, entry.entryId, entry);
      for (const cid of entry.level1Summary.conceptIds) {
        const c = this.concepts.get(cid);
        if (c) await this.storage.set(SRCE_CONCEPTS_NS, cid, c);
      }
    }
    return entry;
  }

  private registerEntrySync(input: SrceRegisterInput): SrceRegistryEntry {
    const now = new Date().toISOString();
    const entryId =
      input.entryId?.trim() ||
      `srce:${input.domain}:${crypto.randomBytes(5).toString('hex')}`;

    // Layer 1: Raw knowledge preservation (NEVER altered or lost)
    const isRawBinary = Boolean(input.rawBytes);
    const rawBuffer = input.rawBytes
      ? Buffer.from(input.rawBytes)
      : Buffer.from(JSON.stringify(input.specification ?? {}), 'utf8');
    const originalSha256 = crypto.createHash('sha256').update(rawBuffer).digest('hex');

    // Layer 2: Structural extraction
    const extractedFields = [...(input.hints?.extractedFields ?? [])];
    const checksumAlgorithms = new Set<string>(input.hints?.checksumAlgorithms ?? []);
    const framingMechanisms = new Set<string>(input.hints?.framingMechanisms ?? []);
    let endianness: string | undefined = input.hints?.endianness;

    if (input.rawBytes && input.rawBytes.byteLength > 0) {
      const struct = analyzeStructuralIntelligence(input.rawBytes);
      if (!endianness && struct.endianness.recommendedEndianness !== 'ambiguous') {
        endianness = struct.endianness.recommendedEndianness;
      }
      if (struct.headersFootersDelimiters.some((h) => h.kind === 'delimiter')) {
        framingMechanisms.add('delimiter_framing');
      }
      if (struct.varintCandidates.length > 0) {
        framingMechanisms.add('varint_leb128');
      }
      for (const cand of struct.topNumericInterpretations.slice(0, 4)) {
        if (!extractedFields.some((f) => f.offset === cand.offset && f.length === cand.length)) {
          extractedFields.push({
            name: `${cand.type}_${cand.offset}`,
            type: cand.type,
            endianness: cand.endianness,
            offset: cand.offset,
            length: cand.length,
          });
        }
      }
    }

    // Layer 3: Semantic Representation — map to shared reusable concepts (stored ONCE!)
    const conceptIds = new Set<string>();
    const conceptBindings: Array<{ conceptId: string; role: string; offsetOrPath?: string }> = [];
    const bindConcept = (cid: string, role: string, offsetOrPath?: string) => {
      if (!this.concepts.has(cid)) return;
      conceptIds.add(cid);
      conceptBindings.push({ conceptId: cid, role, offsetOrPath });
    };

    if (endianness === 'BE') bindConcept('concept:endianness.big_endian', 'primary_byte_order');
    if (endianness === 'LE') bindConcept('concept:endianness.little_endian', 'primary_byte_order');
    if (endianness === 'mixed') {
      bindConcept('concept:endianness.big_endian', 'header_byte_order');
      bindConcept('concept:endianness.little_endian', 'body_or_crc_byte_order');
    }

    for (const fm of framingMechanisms) {
      if (fm.includes('length')) bindConcept('concept:framing.length_prefixed', 'framing');
      if (fm.includes('tlv')) bindConcept('concept:framing.tlv_hierarchical', 'framing');
      if (fm.includes('delim') || fm.includes('cobs') || fm.includes('hdlc')) {
        bindConcept('concept:boundary.delimiter_framing', 'message_boundary');
      }
      if (fm.includes('varint')) bindConcept('concept:framing.varint_leb128', 'integer_encoding');
    }

    for (const chk of checksumAlgorithms) {
      if (chk.includes('modbus')) bindConcept('concept:integrity.crc16_modbus', 'integrity_tail');
      if (chk.includes('crc32')) bindConcept('concept:integrity.crc32_ieee', 'integrity_tail');
      if (chk.includes('rfc1071') || chk.includes('ipv4')) bindConcept('concept:integrity.rfc1071_ones_complement', 'header_checksum');
      if (chk.includes('ed25519') || chk.includes('signature')) bindConcept('concept:integrity.ed25519_signature', 'cryptographic_signature');
    }

    for (const dt of input.hints?.dataTypes ?? []) {
      if (dt.includes('ieee754') || dt.includes('float')) bindConcept('concept:datatype.ieee754_floating_point', 'numeric_encoding');
      if (dt.includes('varint')) bindConcept('concept:framing.varint_leb128', 'integer_encoding');
    }
    if (extractedFields.some((f) => f.type.startsWith('float'))) {
      bindConcept('concept:datatype.ieee754_floating_point', 'numeric_encoding');
    }
    if (input.hints?.addressingScheme?.includes('slave') || input.hints?.addressingScheme?.includes('unit')) {
      bindConcept('concept:addressing.slave_unit_id', 'endpoint_addressing');
    }
    if (input.hints?.errorHandling?.includes('exception') || input.hints?.errorHandling?.includes('0x80')) {
      bindConcept('concept:error.exception_high_bit', 'error_signaling');
    }
    if (input.domain === 'device_capability') {
      bindConcept('concept:capability.usic_contract_bound', 'capability_governance');
    }

    // Update shared concept reference counters (deduplication tracking)
    const conceptIdList = Array.from(conceptIds);
    let dedupSavedBytesEstimate = 0;
    for (const cid of conceptIdList) {
      const c = this.concepts.get(cid)!;
      if (!c.referencedByEntryIds.includes(entryId)) {
        c.referencedByEntryIds.push(entryId);
        c.referenceCount = c.referencedByEntryIds.length;
        c.updatedAt = now;
      }
      // Every shared reference avoids duplicating the concept's canonical definition & traits
      dedupSavedBytesEstimate += Buffer.byteLength(JSON.stringify(c.canonicalDefinition) + JSON.stringify(c.structuralTraits), 'utf8');
    }

    const relationships = conceptBindings.map((b) => ({
      subject: entryId,
      predicate: `uses_${b.role}`,
      object: b.conceptId,
    }));

    // Layer 4: Adaptive Compression according to information type & compressibility
    const level3SpecObj = {
      entryId,
      title: input.title,
      domain: input.domain,
      sourceRef: input.sourceRef,
      tags: input.tags ?? [],
      specification: input.specification ?? null,
      extractedFields,
      conceptBindings,
    };
    const level3RawBuf = Buffer.from(JSON.stringify(level3SpecObj), 'utf8');
    const level3Deflated = zlib.deflateRawSync(level3RawBuf, { level: 9 });
    const level3UseDeflate = level3Deflated.byteLength < level3RawBuf.byteLength;
    const level3StoredBuf = level3UseDeflate ? level3Deflated : level3RawBuf;

    // Choose adaptive compression for Layer 4 raw evidence
    let strategyChosen: SrceAdaptiveCompressionMethod;
    let strategyRationale: string;
    let storedRawBuf: Buffer;

    if (isRawBinary) {
      const entropy = analyzeStatisticalEntropy(rawBuffer);
      const deflated = zlib.deflateRawSync(rawBuffer, { level: 9 });
      if (entropy.deflateRawRatio < 0.92 && deflated.byteLength < rawBuffer.byteLength) {
        strategyChosen = 'lossless_raw_deflate';
        strategyRationale = `Binary sample is compressible (deflateRaw=${entropy.deflateRawRatio}); using lossless raw deflate with SHA-256 verification.`;
        storedRawBuf = deflated;
      } else {
        strategyChosen = 'lossless_raw_uncompressed';
        strategyRationale = `Binary sample is high-entropy or tiny (${rawBuffer.byteLength}B, deflateRaw=${entropy.deflateRawRatio}); storing raw lossless bytes without wasted deflate overhead.`;
        storedRawBuf = rawBuffer;
      }
    } else {
      const deflated = zlib.deflateRawSync(rawBuffer, { level: 9 });
      if (deflated.byteLength < rawBuffer.byteLength) {
        strategyChosen = 'concept_ref_plus_deflate';
        strategyRationale = `Structured ${input.domain} specification benefits from shared-concept deduplication + lossless deflate (${rawBuffer.byteLength}B -> ${deflated.byteLength}B).`;
        storedRawBuf = deflated;
      } else {
        strategyChosen = 'concept_ref_dedup_only';
        strategyRationale = `Compact ${input.domain} specification (${rawBuffer.byteLength}B); shared-concept references provide primary semantic deduplication.`;
        storedRawBuf = rawBuffer;
      }
    }

    const level1Summary = {
      domain: input.domain,
      title: input.title,
      conceptIds: conceptIdList,
      fingerprint: originalSha256.slice(0, 16),
      keyAttributes: {
        rawBytes: rawBuffer.byteLength,
        fieldCount: extractedFields.length,
        conceptCount: conceptIdList.length,
        ...(endianness ? { endianness } : {}),
      },
    };

    const level2Structural = {
      conceptBindings,
      extractedFields,
      relationships,
      endianness,
      checksumAlgorithms: Array.from(checksumAlgorithms),
      framingMechanisms: Array.from(framingMechanisms),
    };

    const rawTotalBytes = rawBuffer.byteLength + dedupSavedBytesEstimate;
    const srceStoredBytes = storedRawBuf.byteLength + Buffer.byteLength(JSON.stringify(level1Summary), 'utf8');

    const entry: SrceRegistryEntry = {
      entryId,
      title: input.title,
      domain: input.domain,
      createdAt: this.entries.get(entryId)?.createdAt ?? now,
      updatedAt: now,
      sourceRef: input.sourceRef,
      tags: input.tags ?? [],
      level1Summary,
      level2Structural,
      level3SpecCompressedBase64: level3StoredBuf.toString('base64'),
      level3SpecRawBytes: level3RawBuf.byteLength,
      level3SpecCompressedBytes: level3StoredBuf.byteLength,
      level4RawEvidence: {
        mediaType: isRawBinary ? 'application/octet-stream' : 'application/json',
        originalSha256,
        originalByteLength: rawBuffer.byteLength,
        compressionMethod: strategyChosen,
        storedPayloadBase64: storedRawBuf.toString('base64'),
        storedByteLength: storedRawBuf.byteLength,
      },
      compressionMetrics: {
        strategyChosen,
        strategyRationale,
        rawTotalBytes,
        srceStoredBytes,
        dedupSavedBytesEstimate,
        compressionRatio: Number((rawTotalBytes / Math.max(1, srceStoredBytes)).toFixed(3)),
      },
    };

    this.entries.set(entryId, entry);
    return entry;
  }

  /**
   * Layer 5: Multi-Resolution Retrieval & Verified Lossless Reconstruction.
   * Retrieves ONLY the detail level needed (1=summary, 2=structural, 3=spec, 4=lossless raw evidence).
   */
  retrieveAtResolution(entryId: string, level: SrceResolutionLevel): SrceReconstructionResult {
    const start = performance.now();
    const entry = this.entries.get(entryId);
    if (!entry) {
      throw new Error(`SRCE registry entry "${entryId}" not found.`);
    }
    const resolvedConcepts = entry.level1Summary.conceptIds
      .map((cid) => this.concepts.get(cid))
      .filter((c): c is SrceSharedConcept => Boolean(c));

    if (level === 1) {
      return {
        entryId,
        resolutionLevel: 1,
        reconstructedAt: new Date().toISOString(),
        retrievalDurationMs: Number((performance.now() - start).toFixed(4)),
        data: entry.level1Summary,
        resolvedConcepts,
      };
    }

    if (level === 2) {
      return {
        entryId,
        resolutionLevel: 2,
        reconstructedAt: new Date().toISOString(),
        retrievalDurationMs: Number((performance.now() - start).toFixed(4)),
        data: {
          summary: entry.level1Summary,
          structural: entry.level2Structural,
        },
        resolvedConcepts,
      };
    }

    if (level === 3) {
      const stored = Buffer.from(entry.level3SpecCompressedBase64, 'base64');
      const rawSpecBuf =
        entry.level3SpecCompressedBytes < entry.level3SpecRawBytes
          ? safeDecompress(stored, 'deflate_raw', this.securityLimits)
          : stored;
      const specObj = JSON.parse(rawSpecBuf.toString('utf8'));
      return {
        entryId,
        resolutionLevel: 3,
        reconstructedAt: new Date().toISOString(),
        retrievalDurationMs: Number((performance.now() - start).toFixed(4)),
        data: specObj,
        resolvedConcepts,
      };
    }

    // Level 4: Exact lossless reconstruction of original raw evidence + SHA-256 verification
    const stored = Buffer.from(entry.level4RawEvidence.storedPayloadBase64, 'base64');
    const method = entry.level4RawEvidence.compressionMethod;
    const rawBuf =
      method === 'lossless_raw_deflate' || method === 'concept_ref_plus_deflate'
        ? safeDecompress(stored, 'deflate_raw', this.securityLimits)
        : stored;
    const computedSha = crypto.createHash('sha256').update(rawBuf).digest('hex');
    const verifiedSha256 = computedSha === entry.level4RawEvidence.originalSha256;

    const data =
      entry.level4RawEvidence.mediaType === 'application/octet-stream'
        ? { rawHex: rawBuf.toString('hex'), byteLength: rawBuf.byteLength, sha256: computedSha }
        : JSON.parse(rawBuf.toString('utf8'));

    return {
      entryId,
      resolutionLevel: 4,
      reconstructedAt: new Date().toISOString(),
      retrievalDurationMs: Number((performance.now() - start).toFixed(4)),
      verifiedSha256,
      data,
      resolvedConcepts,
    };
  }

  /**
   * Cross-protocol transfer learning & fast semantic recognition:
   * Compares a set of observed concepts (or a raw binary buffer) against the
   * entire Universal Language & Encoding Registry using Level-1 concept indexes!
   */
  compareAgainstRegistry(query: { conceptIds?: string[]; rawBuffer?: Buffer; domainFilter?: SrceKnowledgeDomain }): SrceRecognitionMatch[] {
    const queryConcepts = new Set<string>(query.conceptIds ?? []);
    if (query.rawBuffer && query.rawBuffer.byteLength > 0) {
      const struct = analyzeStructuralIntelligence(query.rawBuffer);
      if (struct.endianness.recommendedEndianness === 'BE') queryConcepts.add('concept:endianness.big_endian');
      if (struct.endianness.recommendedEndianness === 'LE') queryConcepts.add('concept:endianness.little_endian');
      if (struct.varintCandidates.length > 0) queryConcepts.add('concept:framing.varint_leb128');
      if (struct.topNumericInterpretations.some((n) => n.type.startsWith('float'))) {
        queryConcepts.add('concept:datatype.ieee754_floating_point');
      }
      if (struct.headersFootersDelimiters.some((h) => h.kind === 'delimiter')) {
        queryConcepts.add('concept:boundary.delimiter_framing');
      }
    }

    const matches: SrceRecognitionMatch[] = [];
    for (const entry of this.entries.values()) {
      if (query.domainFilter && entry.domain !== query.domainFilter) continue;
      const shared = entry.level1Summary.conceptIds.filter((cid) => queryConcepts.has(cid));
      if (shared.length === 0) continue;
      const unionSize = new Set([...entry.level1Summary.conceptIds, ...queryConcepts]).size;
      const jaccard = shared.length / Math.max(1, unionSize);
      matches.push({
        entryId: entry.entryId,
        title: entry.title,
        domain: entry.domain,
        sharedConceptIds: shared,
        similarityScore: Number(jaccard.toFixed(3)),
        reason: `Shares ${shared.length} canonical semantic concept(s): ${shared.join(', ')}.`,
      });
    }

    matches.sort((a, b) => b.similarityScore - a.similarityScore || b.sharedConceptIds.length - a.sharedConceptIds.length);
    return matches;
  }

  /**
   * Benchmarks SRCE against uncompressed and conventional gzip representations
   * for storage, multi-resolution retrieval latency, memory footprint, and 100% SHA-256 reconstruction accuracy.
   */
  benchmarkSrce(): SrceBenchmarkReport {
    const entries = Array.from(this.entries.values());
    let uncompressedRawBytes = 0;
    let conventionalGzipBytes = 0;
    let srceLevel1IndexBytes = 0;
    let srceTotalMultiResolutionBytes = 0;
    let srceDeduplicatedSemanticBytes = 0;

    // Concept library stored ONCE
    const conceptLibraryBytes = Buffer.byteLength(JSON.stringify(Array.from(this.concepts.values())), 'utf8');
    srceDeduplicatedSemanticBytes += conceptLibraryBytes;

    let l1Sum = 0;
    let l2Sum = 0;
    let l3Sum = 0;
    let l4Sum = 0;
    let exactCount = 0;

    for (const entry of entries) {
      // Full expanded raw representation (as if every entry duplicated all referenced concept specs + raw evidence)
      const expandedPayload = Buffer.from(
        JSON.stringify({
          entryId: entry.entryId,
          title: entry.title,
          domain: entry.domain,
          concepts: entry.level1Summary.conceptIds.map((cid) => this.concepts.get(cid)),
          structural: entry.level2Structural,
          rawEvidence: this.retrieveAtResolution(entry.entryId, 4).data,
        }),
        'utf8'
      );
      uncompressedRawBytes += expandedPayload.byteLength;
      conventionalGzipBytes += zlib.gzipSync(expandedPayload).byteLength;

      const l1Bytes = Buffer.byteLength(JSON.stringify(entry.level1Summary), 'utf8');
      srceLevel1IndexBytes += l1Bytes;
      srceTotalMultiResolutionBytes += l1Bytes + entry.level3SpecCompressedBytes + entry.level4RawEvidence.storedByteLength;
      srceDeduplicatedSemanticBytes += l1Bytes + entry.level4RawEvidence.storedByteLength;

      const r1 = this.retrieveAtResolution(entry.entryId, 1);
      const r2 = this.retrieveAtResolution(entry.entryId, 2);
      const r3 = this.retrieveAtResolution(entry.entryId, 3);
      const r4 = this.retrieveAtResolution(entry.entryId, 4);
      l1Sum += r1.retrievalDurationMs;
      l2Sum += r2.retrievalDurationMs;
      l3Sum += r3.retrievalDurationMs;
      l4Sum += r4.retrievalDurationMs;
      if (r4.verifiedSha256 === true) exactCount++;
    }

    const n = Math.max(1, entries.length);
    const totalConceptReferences = Array.from(this.concepts.values()).reduce((a, c) => a + c.referenceCount, 0);

    return {
      benchmarkedAt: new Date().toISOString(),
      entryCount: entries.length,
      sharedConceptCount: this.concepts.size,
      totalConceptReferences,
      storageComparison: {
        uncompressedRawBytes,
        conventionalGzipBytes,
        srceLevel1IndexBytes,
        srceTotalMultiResolutionBytes,
        srceDeduplicatedSemanticBytes,
        srceVsUncompressedRatio: Number((uncompressedRawBytes / Math.max(1, srceTotalMultiResolutionBytes)).toFixed(3)),
        srceLevel1VsUncompressedRatio: Number((uncompressedRawBytes / Math.max(1, srceLevel1IndexBytes)).toFixed(3)),
        srceVsGzipSemanticRatio: Number((conventionalGzipBytes / Math.max(1, srceLevel1IndexBytes)).toFixed(3)),
      },
      retrievalLatencyMs: {
        level1AvgMs: Number((l1Sum / n).toFixed(4)),
        level2AvgMs: Number((l2Sum / n).toFixed(4)),
        level3AvgMs: Number((l3Sum / n).toFixed(4)),
        level4LosslessAvgMs: Number((l4Sum / n).toFixed(4)),
      },
      reconstructionAccuracy: {
        entriesTested: entries.length,
        sha256VerifiedExactCount: exactCount,
        accuracyRatio: entries.length > 0 ? Number((exactCount / entries.length).toFixed(4)) : 1,
      },
      memoryFootprintKb: Number(((srceTotalMultiResolutionBytes + conceptLibraryBytes) / 1024).toFixed(2)),
    };
  }

  listConcepts(): SrceSharedConcept[] {
    return Array.from(this.concepts.values()).sort((a, b) => b.referenceCount - a.referenceCount);
  }

  getEntry(entryId: string): SrceRegistryEntry | undefined {
    return this.entries.get(entryId);
  }

  listEntries(domain?: SrceKnowledgeDomain): SrceRegistryEntry[] {
    const all = Array.from(this.entries.values());
    return (domain ? all.filter((e) => e.domain === domain) : all).sort((a, b) =>
      b.updatedAt.localeCompare(a.updatedAt)
    );
  }

  getOverview() {
    const entries = this.listEntries();
    const concepts = this.listConcepts();
    const byDomain: Record<string, number> = {};
    for (const e of entries) byDomain[e.domain] = (byDomain[e.domain] ?? 0) + 1;
    return {
      sharedConceptCount: concepts.length,
      totalConceptReferences: concepts.reduce((a, c) => a + c.referenceCount, 0),
      entryCount: entries.length,
      entriesByDomain: byDomain,
      topSharedConcepts: concepts.slice(0, 8),
      recentEntries: entries.slice(0, 12).map((e) => ({
        entryId: e.entryId,
        title: e.title,
        domain: e.domain,
        conceptCount: e.level1Summary.conceptIds.length,
        rawBytes: e.level4RawEvidence.originalByteLength,
        storedBytes: e.level4RawEvidence.storedByteLength,
        strategy: e.compressionMetrics.strategyChosen,
        compressionRatio: e.compressionMetrics.compressionRatio,
        originalSha256: e.level4RawEvidence.originalSha256,
      })),
    };
  }
}
