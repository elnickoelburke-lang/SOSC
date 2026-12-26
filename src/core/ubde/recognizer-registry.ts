import { inspectBinaryHeaderBuffer } from '../umade/binary-inspector.js';
import { analyzeUnknownBinaryFrame } from '../upf/protocol-library.js';
import { StorageAdapter } from '../storage/storage.js';
import { BinaryIntegrityVerifier } from './integrity.js';
import { UbdeBoundsError } from './primitives.js';
import {
  DEFAULT_UBDE_SECURITY_LIMITS,
  UbdeBinarySchema,
  UbdeCodecPlugin,
  UbdeFormatId,
  UbdeFormatRecognitionResult,
  UbdeRecognitionCandidate,
  UbdeSecurityLimits,
} from './types.js';

const UBDE_SCHEMAS_NS = 'ubde_schemas';

export const BUILT_IN_UBDE_SCHEMAS: readonly UbdeBinarySchema[] = [
  {
    schemaId: 'sosc.telemetry.sensor.v1',
    name: 'SoSC Sensor Telemetry Frame (Protobuf)',
    version: '1.0.0',
    format: 'protobuf',
    endianness: 'LE',
    description: 'Standard heterogeneous device sensor telemetry frame (deviceId, timestampMs, temperatureC, batteryPct, healthy, deltaOffset).',
    registeredAt: '2026-12-25T00:00:00.000Z',
    builtIn: true,
    fields: [
      { name: 'deviceId', fieldId: 1, type: 'string', required: true },
      { name: 'timestampMs', fieldId: 2, type: 'varint', required: true, semanticUnit: 'ms' },
      { name: 'temperatureC', fieldId: 3, type: 'float64', semanticUnit: 'degC' },
      { name: 'batteryPct', fieldId: 4, type: 'uint32', semanticUnit: 'percent' },
      { name: 'healthy', fieldId: 5, type: 'bool' },
      { name: 'deltaOffset', fieldId: 6, type: 'sint', semanticUnit: 'ticks' },
      { name: 'rawReading', fieldId: 7, type: 'bytes' },
    ],
  },
  {
    schemaId: 'sosc.network.ipv4_header.v1',
    name: 'IPv4 Header Bitfields (RFC 791)',
    version: '1.0.0',
    format: 'network_packet',
    endianness: 'BE',
    description: 'Bit-level IPv4 packet header layout with version, IHL, DSCP, ECN, flags, and fragment offset.',
    registeredAt: '2026-12-25T00:00:00.000Z',
    builtIn: true,
    fields: [
      {
        name: 'version_ihl_tos',
        fieldId: 1,
        type: 'uint16',
        endianness: 'BE',
        bitFields: [
          { name: 'version', bitOffset: 0, bitLength: 4 },
          { name: 'ihl', bitOffset: 4, bitLength: 4 },
          { name: 'dscp', bitOffset: 8, bitLength: 6 },
          { name: 'ecn', bitOffset: 14, bitLength: 2 },
        ],
      },
      { name: 'totalLength', fieldId: 2, type: 'uint16', endianness: 'BE', semanticUnit: 'bytes' },
      { name: 'ttl', fieldId: 3, type: 'uint8', semanticUnit: 'hops' },
      { name: 'protocol', fieldId: 4, type: 'uint8' },
    ],
  },
  {
    schemaId: 'sosc.industrial.modbus_rtu.v1',
    name: 'Industrial Modbus RTU Holding Register Frame',
    version: '1.0.0',
    format: 'industrial_modbus',
    endianness: 'BE',
    description: 'Modbus RTU PDU + trailing little-endian CRC-16/MODBUS integrity check.',
    registeredAt: '2026-12-25T00:00:00.000Z',
    builtIn: true,
    fields: [
      { name: 'unitId', fieldId: 1, type: 'uint8', required: true },
      { name: 'functionCode', fieldId: 2, type: 'uint8', required: true },
      { name: 'dataHex', fieldId: 3, type: 'bytes' },
    ],
  },
  {
    schemaId: 'sosc.device.control_tlv.v1',
    name: 'Device Control Command TLV',
    version: '1.0.0',
    format: 'tlv',
    endianness: 'BE',
    description: 'Generic 1-byte tag, 2-byte big-endian length TLV envelope for constrained devices.',
    registeredAt: '2026-12-25T00:00:00.000Z',
    builtIn: true,
    fields: [
      { name: 'command', fieldId: 1, type: 'string', required: true },
      { name: 'target', fieldId: 2, type: 'string' },
      { name: 'payload', fieldId: 3, type: 'bytes' },
    ],
  },
];

/**
 * BinarySchemaRegistry stores built-in and dynamically registered binary schemas
 * with optional StorageAdapter persistence across SoSC restarts.
 */
export class BinarySchemaRegistry {
  private readonly schemas = new Map<string, UbdeBinarySchema>();
  private readonly storage?: StorageAdapter;

  constructor(storage?: StorageAdapter) {
    this.storage = storage;
    for (const schema of BUILT_IN_UBDE_SCHEMAS) {
      this.schemas.set(schema.schemaId, { ...schema, fields: schema.fields.map((f) => ({ ...f })) });
    }
  }

  async hydrate(): Promise<void> {
    if (!this.storage) return;
    const saved = await this.storage.list<UbdeBinarySchema>(UBDE_SCHEMAS_NS);
    for (const schema of saved) {
      if (schema?.schemaId) {
        this.schemas.set(schema.schemaId, schema);
      }
    }
  }

  async registerSchema(schema: Omit<UbdeBinarySchema, 'registeredAt'> & { registeredAt?: string }): Promise<UbdeBinarySchema> {
    if (!schema.schemaId || !/^[a-zA-Z0-9._:-]{2,120}$/.test(schema.schemaId)) {
      throw new UbdeBoundsError(
        'UBDE_INVALID_SCHEMA_ID',
        'schemaId must be 2-120 characters matching [a-zA-Z0-9._:-].'
      );
    }
    if (!Array.isArray(schema.fields) || schema.fields.length === 0) {
      throw new UbdeBoundsError('UBDE_INVALID_SCHEMA', 'Schema must define at least one field.');
    }
    const stored: UbdeBinarySchema = {
      ...schema,
      registeredAt: schema.registeredAt ?? new Date().toISOString(),
      builtIn: false,
    };
    this.schemas.set(stored.schemaId, stored);
    if (this.storage) {
      await this.storage.set(UBDE_SCHEMAS_NS, stored.schemaId, stored);
    }
    return stored;
  }

  getSchema(schemaId: string): UbdeBinarySchema | undefined {
    return this.schemas.get(schemaId);
  }

  listSchemas(format?: UbdeFormatId): UbdeBinarySchema[] {
    const all = Array.from(this.schemas.values());
    return format ? all.filter((s) => s.format === format) : all;
  }
}

/**
 * BinaryFormatRecognizer unifies:
 * 1. Existing UECTE executable binary header inspection (ELF / PE / Mach-O / Fat Mach-O / ZIP / APK)
 * 2. Registered UBDE codec plugin detectors (UDCA manifest, IPv4/UDP/TCP, Modbus RTU/TCP, ASN.1 DER, JSON, CBOR, MessagePack, Protobuf, custom plugins)
 * 3. Existing UPF unknown-frame structural profiler (Shannon entropy, ASCII ratio, delimiters, length prefixes)
 *
 * Security Guarantee: Recognition is strictly read-only inspection. It NEVER executes embedded code
 * and NEVER fabricates semantics for unknown binary structures.
 */
export class BinaryFormatRecognizer {
  recognize(
    buf: Buffer,
    codecs: readonly UbdeCodecPlugin[],
    options: { sourceDeviceId?: string; limits?: Partial<UbdeSecurityLimits> } = {}
  ): UbdeFormatRecognitionResult {
    const limits: UbdeSecurityLimits = { ...DEFAULT_UBDE_SECURITY_LIMITS, ...options.limits };
    if (buf.byteLength > limits.maxInputBytes) {
      throw new UbdeBoundsError(
        'UBDE_INPUT_TOO_LARGE',
        `Inspection payload (${buf.byteLength} bytes) exceeds limit (${limits.maxInputBytes} bytes).`
      );
    }

    const sha256 = BinaryIntegrityVerifier.sha256Hex(buf);
    const candidates: UbdeRecognitionCandidate[] = [];

    // 1. Existing UECTE / UMADE executable binary header inspector (ELF, PE, Mach-O, ZIP/APK)
    const executableHeader = inspectBinaryHeaderBuffer(buf);
    if (executableHeader.inspected && executableHeader.detectedFormat !== 'unknown') {
      candidates.push({
        format: 'executable_header',
        confidence: 0.99,
        reason: `UECTE binary inspector identified ${executableHeader.detectedFormat} (${executableHeader.detectedArchitectures.join(', ') || 'arch unknown'}).`,
        protocolHint: executableHeader.detectedFormat,
      });
    }

    // 2. Codec plugin detectors
    for (const codec of codecs) {
      if (!codec.detect) continue;
      try {
        const hit = codec.detect(buf, limits);
        if (hit) candidates.push(hit);
      } catch {
        // Malformed inputs must never crash recognition
      }
    }

    candidates.sort((a, b) => b.confidence - a.confidence);
    const top = candidates[0];

    // High-enough confidence match found
    if (top && top.confidence >= 0.7) {
      return {
        detectedFormat: top.format,
        confidence: top.confidence,
        isUnknown: false,
        byteLength: buf.byteLength,
        sha256,
        candidates,
        executableHeader: executableHeader.inspected ? executableHeader : undefined,
        safetyNote:
          'Static read-only structural recognition completed. No embedded payload instructions were executed.',
      };
    }

    // 3. Unknown or low-confidence binary structure -> delegate safely to UPF unknown profiler
    const unknownProfile = analyzeUnknownBinaryFrame(buf, options.sourceDeviceId ?? 'ubde_inspector');
    return {
      detectedFormat: 'unknown',
      confidence: top ? top.confidence : 0,
      isUnknown: true,
      byteLength: buf.byteLength,
      sha256,
      candidates,
      executableHeader: executableHeader.inspected ? executableHeader : undefined,
      unknownProfile,
      safetyNote:
        'Unrecognized binary format. UBDE extracted structural byte statistics only and will refuse speculative executable translation.',
    };
  }
}
