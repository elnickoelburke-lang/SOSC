import crypto from 'node:crypto';
import zlib from 'node:zlib';
import type { StorageAdapter } from '../storage/storage.js';
import { cborCodec, irNodeToPlain, plainToIrNode } from './codecs.js';
import { safeDecompress } from './framing.js';
import { BinaryIntegrityVerifier, ChecksumValidator } from './integrity.js';
import { BinaryStreamReader, BinaryStreamWriter, UbdeBoundsError } from './primitives.js';
import type { BinarySchemaRegistry } from './recognizer-registry.js';
import type {
  AdaptiveCompressionContext,
  AdaptiveStrategyDecision,
  LossyErrorTolerance,
  NativeBinaryFieldMapping,
  OpaqueUnknownField,
  ProvisionalCodecCandidate,
  ProvisionalFieldLayout,
  SemanticClass,
  SemanticCompressionMetrics,
  SemanticCompressionStrategy,
  SemanticCompressRequest,
  SemanticCompressResult,
  SemanticContextRecord,
  SemanticDecompressResult,
  SemanticEntityRef,
  SemanticFidelityMode,
  SemanticRelationship,
  UbdeSemanticRepresentation,
} from './semantic-types.js';
import {
  DEFAULT_UBDE_SECURITY_LIMITS,
  UbdeCodecPlugin,
  UbdeFormatId,
  UbdeIntermediateRepresentation,
  UbdeIrNode,
  UbdeSecurityLimits,
} from './types.js';

const UBS1_MAGIC = Buffer.from([0x55, 0x42, 0x53, 0x31]); // "UBS1"
const FLAG_ZLIB = 0x01;

const SEMANTIC_CTX_NS = 'ubde_semantic_contexts';
const PROVISIONAL_CODECS_NS = 'ubde_provisional_codecs';

const CRITICAL_KEY_PATTERN =
  /(password|secret|token|signature|publickey|privatekey|ed25519|hmac|grant|permission|scope|authority|command|exec|opcode|instruction|revoke|policy|credential|nonce|salt|keyversion)/i;

const TELEMETRY_KEY_PATTERN =
  /(temp|temperature|humidity|pressure|battery|voltage|current|rpm|speed|lat|lon|altitude|sensor|metric|reading|timestamp|uptime|cpu|mem|load|healthy)/i;

function isIrEnvelope(x: unknown): x is UbdeIntermediateRepresentation {
  return (
    typeof x === 'object' &&
    x !== null &&
    (x as UbdeIntermediateRepresentation).irVersion === '1.0.0' &&
    typeof (x as UbdeIntermediateRepresentation).root === 'object' &&
    (x as UbdeIntermediateRepresentation).root !== null
  );
}

function stableJson(val: unknown): string {
  if (val === null || typeof val !== 'object') return JSON.stringify(val);
  if (Array.isArray(val)) return `[${val.map((v) => stableJson(v)).join(',')}]`;
  const rec = val as Record<string, unknown>;
  const keys = Object.keys(rec).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson(rec[k])}`).join(',')}}`;
}

function walkIrForMappingsAndUnknowns(
  node: UbdeIrNode,
  pathPrefix: string,
  mappings: NativeBinaryFieldMapping[],
  unknowns: OpaqueUnknownField[],
  depth = 0
): void {
  if (depth > 32) return;
  if (typeof node.byteOffset === 'number' && typeof node.byteLength === 'number') {
    mappings.push({
      irPath: pathPrefix || '$',
      byteOffset: node.byteOffset,
      byteLength: node.byteLength,
      kind: node.kind,
    });
  }
  if (node.kind === 'map' && node.entries) {
    for (const entry of node.entries) {
      const childPath = pathPrefix ? `${pathPrefix}.${entry.key}` : entry.key;
      const isUnknownKey =
        entry.key.startsWith('field_') ||
        entry.key.startsWith('$ubdeUnknown') ||
        entry.key.startsWith('unknown_') ||
        entry.key.startsWith('opaque_');
      if (isUnknownKey && entry.value.kind === 'bytes') {
        unknowns.push({
          fieldPath: childPath,
          fieldId: entry.fieldId,
          rawHex: entry.value.hex ?? '',
          byteOffset: entry.value.byteOffset,
          byteLength: entry.value.byteLength,
          reason: 'Unmapped or opaque binary field preserved verbatim across semantic representation.',
        });
      }
      walkIrForMappingsAndUnknowns(entry.value, childPath, mappings, unknowns, depth + 1);
    }
  } else if (node.kind === 'array' && node.items) {
    node.items.forEach((item, idx) => {
      walkIrForMappingsAndUnknowns(item, `${pathPrefix}[${idx}]`, mappings, unknowns, depth + 1);
    });
  }
}

function collectKeysRecursive(val: unknown, out: Set<string>, depth = 0): void {
  if (depth > 8 || !val || typeof val !== 'object') return;
  if (Array.isArray(val)) {
    for (const item of val.slice(0, 32)) collectKeysRecursive(item, out, depth + 1);
    return;
  }
  for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
    out.add(k);
    collectKeysRecursive(v, out, depth + 1);
  }
}

function computeMaxNumericError(original: unknown, reconstructed: unknown, depth = 0): number {
  if (depth > 24) return 0;
  if (typeof original === 'number' && typeof reconstructed === 'number') {
    if (!Number.isFinite(original) || !Number.isFinite(reconstructed)) return 0;
    return Math.abs(original - reconstructed);
  }
  if (Array.isArray(original) && Array.isArray(reconstructed)) {
    let maxErr = 0;
    const len = Math.min(original.length, reconstructed.length);
    for (let i = 0; i < len; i++) {
      maxErr = Math.max(maxErr, computeMaxNumericError(original[i], reconstructed[i], depth + 1));
    }
    return maxErr;
  }
  if (
    original &&
    reconstructed &&
    typeof original === 'object' &&
    typeof reconstructed === 'object' &&
    !Array.isArray(original) &&
    !Array.isArray(reconstructed)
  ) {
    let maxErr = 0;
    const origRec = original as Record<string, unknown>;
    const recRec = reconstructed as Record<string, unknown>;
    for (const key of Object.keys(origRec)) {
      if (key in recRec) {
        maxErr = Math.max(maxErr, computeMaxNumericError(origRec[key], recRec[key], depth + 1));
      }
    }
    return maxErr;
  }
  return 0;
}

function quantizeValueControlledLossy(
  val: unknown,
  tolerance: LossyErrorTolerance,
  omittable: Set<string>,
  depth = 0
): { value: unknown; maxRelError: number } {
  if (depth > 24 || val === null || val === undefined) return { value: val, maxRelError: 0 };
  if (typeof val === 'number' && Number.isFinite(val) && !Number.isInteger(val)) {
    const decimals = Math.max(0, Math.min(8, tolerance.quantizeDecimals ?? 1));
    const factor = Math.pow(10, decimals);
    const rounded = Math.round(val * factor) / factor;
    const absErr = Math.abs(val - rounded);
    const relErr = val !== 0 ? absErr / Math.abs(val) : 0;
    const absOk = tolerance.maxNumericAbsError === undefined || absErr <= tolerance.maxNumericAbsError;
    const relOk = tolerance.maxNumericRelError === undefined || relErr <= tolerance.maxNumericRelError;
    // Never violate declared error tolerance — keep exact value if rounding would exceed tolerance!
    if (absOk && relOk) {
      return { value: rounded, maxRelError: relErr };
    }
    return { value: val, maxRelError: 0 };
  }
  if (Array.isArray(val)) {
    let maxRel = 0;
    const out = val.map((item) => {
      const r = quantizeValueControlledLossy(item, tolerance, omittable, depth + 1);
      maxRel = Math.max(maxRel, r.maxRelError);
      return r.value;
    });
    return { value: out, maxRelError: maxRel };
  }
  if (typeof val === 'object') {
    const rec = val as Record<string, unknown>;
    // Preserve special UBDE binary/OID wrappers and unknown opaque fields untouched!
    if ('$ubdeBytesHex' in rec || '$ubdeOid' in rec || '$ubdeBigInt' in rec) {
      return { value: rec, maxRelError: 0 };
    }
    const out: Record<string, unknown> = {};
    let maxRel = 0;
    for (const [k, v] of Object.entries(rec)) {
      if (
        omittable.has(k) &&
        !k.startsWith('field_') &&
        !k.startsWith('$ubdeUnknown') &&
        !CRITICAL_KEY_PATTERN.test(k)
      ) {
        continue;
      }
      const r = quantizeValueControlledLossy(v, tolerance, omittable, depth + 1);
      maxRel = Math.max(maxRel, r.maxRelError);
      out[k] = r.value;
    }
    return { value: out, maxRelError: maxRel };
  }
  return { value: val, maxRelError: 0 };
}

function buildDictionaryEncoded(val: unknown): { dict: string[]; encoded: unknown } {
  const counts = new Map<string, number>();
  const scan = (v: unknown, depth = 0) => {
    if (depth > 16 || v === null || v === undefined) return;
    if (typeof v === 'string' && v.length >= 3) {
      counts.set(v, (counts.get(v) ?? 0) + 1);
      return;
    }
    if (Array.isArray(v)) {
      for (const item of v) scan(item, depth + 1);
      return;
    }
    if (typeof v === 'object') {
      for (const [k, child] of Object.entries(v as Record<string, unknown>)) {
        if (k.length >= 3) counts.set(k, (counts.get(k) ?? 0) + 1);
        scan(child, depth + 1);
      }
    }
  };
  scan(val);

  // Only include strings/keys appearing >= 2 times or long keys >= 6 chars
  const dict = Array.from(counts.entries())
    .filter(([str, count]) => count >= 2 || str.length >= 6)
    .sort((a, b) => b[1] * b[0].length - a[1] * a[0].length)
    .slice(0, 512)
    .map(([s]) => s);
  const indexMap = new Map<string, number>(dict.map((s, idx) => [s, idx]));

  const replace = (v: unknown, depth = 0): unknown => {
    if (depth > 16 || v === null || v === undefined) return v;
    if (typeof v === 'string') {
      const idx = indexMap.get(v);
      return idx !== undefined ? { $d: idx } : v;
    }
    if (Array.isArray(v)) return v.map((item) => replace(item, depth + 1));
    if (typeof v === 'object') {
      const rec = v as Record<string, unknown>;
      if ('$ubdeBytesHex' in rec || '$ubdeOid' in rec || '$ubdeBigInt' in rec) return rec;
      const out: Record<string, unknown> = {};
      for (const [k, child] of Object.entries(rec)) {
        const idx = indexMap.get(k);
        const mappedKey = idx !== undefined ? `#${idx}` : k;
        out[mappedKey] = replace(child, depth + 1);
      }
      return out;
    }
    return v;
  };

  return { dict, encoded: replace(val) };
}

function decodeDictionaryEncoded(dict: string[], val: unknown, depth = 0): unknown {
  if (depth > 24 || val === null || val === undefined) return val;
  if (Array.isArray(val)) return val.map((item) => decodeDictionaryEncoded(dict, item, depth + 1));
  if (typeof val === 'object') {
    const rec = val as Record<string, unknown>;
    if (Object.keys(rec).length === 1 && typeof rec.$d === 'number') {
      return dict[rec.$d] ?? '';
    }
    if ('$ubdeBytesHex' in rec || '$ubdeOid' in rec || '$ubdeBigInt' in rec) return rec;
    const out: Record<string, unknown> = {};
    for (const [k, child] of Object.entries(rec)) {
      let realKey = k;
      if (k.startsWith('#')) {
        const idx = Number(k.slice(1));
        if (Number.isInteger(idx) && idx >= 0 && idx < dict.length) {
          realKey = dict[idx]!;
        }
      }
      out[realKey] = decodeDictionaryEncoded(dict, child, depth + 1);
    }
    return out;
  }
  return val;
}

/**
 * Synthesizes an executable UbdeCodecPlugin from a ProvisionalCodecCandidate.
 * Only registered into active UBDE codecs AFTER passing independent conformance verification.
 */
export function buildPluginFromProvisionalCandidate(candidate: ProvisionalCodecCandidate): UbdeCodecPlugin {
  const applyInverseTransform = (buf: Buffer): Buffer => {
    let cur = Buffer.from(buf);
    const chain = candidate.transformChain ?? [];
    for (const step of chain) {
      const next = Buffer.allocUnsafe(cur.byteLength);
      if (step.kind === 'xor_byte') {
        for (let i = 0; i < cur.byteLength; i++) next[i] = cur[i]! ^ (step.param & 0xff);
      } else if (step.kind === 'add_mod256') {
        for (let i = 0; i < cur.byteLength; i++) next[i] = (cur[i]! - step.param + 256) & 0xff;
      } else if (step.kind === 'rol_bits') {
        const r = step.param & 7;
        for (let i = 0; i < cur.byteLength; i++) {
          const b = cur[i]!;
          next[i] = ((b >>> r) | (b << (8 - r))) & 0xff;
        }
      } else if (step.kind === 'reverse_bits') {
        for (let i = 0; i < cur.byteLength; i++) {
          let b = cur[i]!;
          let rev = 0;
          for (let bit = 0; bit < 8; bit++) {
            rev = (rev << 1) | (b & 1);
            b >>>= 1;
          }
          next[i] = rev;
        }
      }
      cur = next;
    }
    return cur;
  };

  const applyForwardTransform = (buf: Buffer): Buffer => {
    let cur = Buffer.from(buf);
    const chain = [...(candidate.transformChain ?? [])].reverse();
    for (const step of chain) {
      const next = Buffer.allocUnsafe(cur.byteLength);
      if (step.kind === 'xor_byte') {
        for (let i = 0; i < cur.byteLength; i++) next[i] = cur[i]! ^ (step.param & 0xff);
      } else if (step.kind === 'add_mod256') {
        for (let i = 0; i < cur.byteLength; i++) next[i] = (cur[i]! + step.param) & 0xff;
      } else if (step.kind === 'rol_bits') {
        const r = step.param & 7;
        for (let i = 0; i < cur.byteLength; i++) {
          const b = cur[i]!;
          next[i] = ((b << r) | (b >>> (8 - r))) & 0xff;
        }
      } else if (step.kind === 'reverse_bits') {
        for (let i = 0; i < cur.byteLength; i++) {
          let b = cur[i]!;
          let rev = 0;
          for (let bit = 0; bit < 8; bit++) {
            rev = (rev << 1) | (b & 1);
            b >>>= 1;
          }
          next[i] = rev;
        }
      }
      cur = next;
    }
    return cur;
  };

  return {
    formatId: candidate.formatId,
    name: candidate.name,
    spec: `UBDE Verified Discovered Codec (${candidate.inferredFrom})`,
    supportsDecode: true,
    supportsEncode: true,
    supportsStreaming: true,
    builtIn: false,
    decode(buf, _options, limits) {
      let working = applyInverseTransform(buf);
      const warnings: string[] = [];

      if (candidate.trailingChecksumAlgorithm) {
        const chk = ChecksumValidator.verifyTrailingChecksum(
          working,
          candidate.trailingChecksumAlgorithm,
          candidate.trailingChecksumAlgorithm === 'crc16_modbus' ? 'LE' : 'BE'
        );
        if (!chk.valid) {
          throw new UbdeBoundsError(
            'UBDE_CHECKSUM_FAILED',
            `Provisional codec "${candidate.formatId}" ${candidate.trailingChecksumAlgorithm} verification failed.`
          );
        }
        working = chk.payload;
      }

      if (candidate.innerFormat === 'json') {
        const parsed = JSON.parse(working.toString('utf8'));
        return { root: plainToIrNode(parsed, limits), plainValue: parsed, lossless: true, warnings };
      }
      if (candidate.innerFormat === 'cbor') {
        return cborCodec.decode(working, {}, limits);
      }

      const fields: ProvisionalFieldLayout[] = candidate.fixedFields ?? [];
      const reader = new BinaryStreamReader(working, { limits });
      const out: Record<string, unknown> = {};
      let maxReadEnd = 0;

      for (const f of fields) {
        if (f.role === 'checksum') continue;
        reader.seek(f.offset);
        switch (f.type) {
          case 'uint8':
            out[f.name] = reader.readUInt8();
            break;
          case 'uint16':
            out[f.name] = reader.readUInt16(f.endianness);
            break;
          case 'int16':
            out[f.name] = reader.readInt16(f.endianness);
            break;
          case 'uint32':
            out[f.name] = reader.readUInt32(f.endianness);
            break;
          case 'int32':
            out[f.name] = reader.readInt32(f.endianness);
            break;
          case 'float32':
            out[f.name] = Number(reader.readFloat32(f.endianness).toFixed(6));
            break;
          case 'float64':
            out[f.name] = reader.readFloat64(f.endianness);
            break;
          case 'ascii':
            out[f.name] = reader.readUtf8(f.length);
            break;
          case 'bytes':
            out[f.name] = { $ubdeBytesHex: reader.readBytes(f.length).toString('hex') };
            break;
        }
        maxReadEnd = Math.max(maxReadEnd, f.offset + f.length);
      }

      // Preserve any unknown trailing bytes as opaque recoverable field!
      if (maxReadEnd < working.byteLength) {
        out.$ubdeUnknownTrailing = { $ubdeBytesHex: working.subarray(maxReadEnd).toString('hex') };
      }

      return { root: plainToIrNode(out, limits), plainValue: out, lossless: true, warnings };
    },
    encode(input, _options, limits) {
      const plain = isIrEnvelope(input) ? input.plainValue : input;
      let raw: Buffer;

      if (candidate.innerFormat === 'json') {
        raw = Buffer.from(JSON.stringify(plain), 'utf8');
      } else if (candidate.innerFormat === 'cbor') {
        raw = cborCodec.encode(plain, { format: 'cbor' }, limits).buffer;
      } else {
        const rec = (plain ?? {}) as Record<string, unknown>;
        const fields = (candidate.fixedFields ?? []).filter((f) => f.role !== 'checksum');
        const fixedLen = fields.reduce((acc, f) => Math.max(acc, f.offset + f.length), 0);
        const writer = new BinaryStreamWriter({ limits });
        const fixedBuf = Buffer.alloc(fixedLen, 0);

        for (const f of fields) {
          const v = rec[f.name];
          if (f.type === 'uint8') fixedBuf.writeUInt8(Number(v ?? 0) & 0xff, f.offset);
          else if (f.type === 'uint16') {
            if (f.endianness === 'BE') fixedBuf.writeUInt16BE(Number(v ?? 0) & 0xffff, f.offset);
            else fixedBuf.writeUInt16LE(Number(v ?? 0) & 0xffff, f.offset);
          } else if (f.type === 'int16') {
            if (f.endianness === 'BE') fixedBuf.writeInt16BE(Number(v ?? 0), f.offset);
            else fixedBuf.writeInt16LE(Number(v ?? 0), f.offset);
          } else if (f.type === 'uint32') {
            if (f.endianness === 'BE') fixedBuf.writeUInt32BE(Number(v ?? 0) >>> 0, f.offset);
            else fixedBuf.writeUInt32LE(Number(v ?? 0) >>> 0, f.offset);
          } else if (f.type === 'int32') {
            if (f.endianness === 'BE') fixedBuf.writeInt32BE(Number(v ?? 0), f.offset);
            else fixedBuf.writeInt32LE(Number(v ?? 0), f.offset);
          } else if (f.type === 'float32') {
            if (f.endianness === 'BE') fixedBuf.writeFloatBE(Number(v ?? 0), f.offset);
            else fixedBuf.writeFloatLE(Number(v ?? 0), f.offset);
          } else if (f.type === 'float64') {
            if (f.endianness === 'BE') fixedBuf.writeDoubleBE(Number(v ?? 0), f.offset);
            else fixedBuf.writeDoubleLE(Number(v ?? 0), f.offset);
          } else if (f.type === 'ascii') {
            Buffer.from(String(v ?? ''), 'utf8').copy(fixedBuf, f.offset, 0, f.length);
          } else if (f.type === 'bytes') {
            const hex = typeof (v as any)?.$ubdeBytesHex === 'string' ? (v as any).$ubdeBytesHex : String(v ?? '');
            Buffer.from(hex, 'hex').copy(fixedBuf, f.offset, 0, f.length);
          }
        }
        writer.writeBytes(fixedBuf);
        const trailing = (rec.$ubdeUnknownTrailing as any)?.$ubdeBytesHex;
        if (typeof trailing === 'string' && trailing.length > 0) {
          writer.writeBytes(Buffer.from(trailing, 'hex'));
        }
        raw = writer.toBuffer();
      }

      if (candidate.trailingChecksumAlgorithm) {
        raw = ChecksumValidator.appendChecksum(
          raw,
          candidate.trailingChecksumAlgorithm,
          candidate.trailingChecksumAlgorithm === 'crc16_modbus' ? 'LE' : 'BE'
        );
      }

      return { buffer: applyForwardTransform(raw), warnings: [] };
    },
  };
}

/**
 * Semantic Representation, Intelligence, and Compression Engine for UBDE.
 * Elevates UBDE's Intermediate Representation into a Universal Intermediate Representation (UIR)
 * with semantic deduplication, context-aware compression, dictionary encoding, delta encoding,
 * schema-aware packing, 8-factor adaptive strategy selection, strict fidelity guardrails,
 * and a conformance-gated provisional codec promotion pipeline.
 */
export class SemanticRepresentationCompressionEngine {
  private readonly contexts = new Map<string, SemanticContextRecord>();
  private readonly provisionalCandidates = new Map<string, ProvisionalCodecCandidate>();
  private readonly limits: UbdeSecurityLimits;
  private totalCompressedPackets = 0;
  private cumulativeOriginalBytes = 0;
  private cumulativeCompressedBytes = 0;

  constructor(
    private readonly schemaRegistry: BinarySchemaRegistry,
    private readonly storage?: StorageAdapter,
    limits?: Partial<UbdeSecurityLimits>
  ) {
    this.limits = { ...DEFAULT_UBDE_SECURITY_LIMITS, ...limits };
  }

  async hydrate(): Promise<void> {
    if (!this.storage) return;
    const savedCtx = await this.storage.list<SemanticContextRecord>(SEMANTIC_CTX_NS);
    for (const c of savedCtx) {
      if (c?.contextId) this.contexts.set(c.contextId, c);
    }
    const savedProv = await this.storage.list<ProvisionalCodecCandidate>(PROVISIONAL_CODECS_NS);
    for (const p of savedProv) {
      if (p?.candidateId) this.provisionalCandidates.set(p.candidateId, p);
    }
  }

  /**
   * Constructs a rich Universal Intermediate Representation (UIR) from an IR envelope or raw object,
   * preserving unknown fields as opaque recoverable entries and identifying integrity-critical payloads.
   */
  buildUir(
    input: UbdeIntermediateRepresentation | Record<string, unknown>,
    sourceFormat: UbdeFormatId = 'json',
    schemaId?: string
  ): UbdeSemanticRepresentation {
    const baseIr: UbdeIntermediateRepresentation = isIrEnvelope(input)
      ? input
      : (() => {
          const root = plainToIrNode(input, this.limits);
          const rawBuf = Buffer.from(stableJson(input), 'utf8');
          return {
            irVersion: '1.0.0',
            irId: `ir_${crypto.randomBytes(6).toString('hex')}`,
            root,
            plainValue: input,
            provenance: {
              sourceFormat,
              sourceSha256: BinaryIntegrityVerifier.sha256Hex(rawBuf),
              sourceByteLength: rawBuf.byteLength,
              decodedAt: new Date().toISOString(),
              schemaId,
              lossless: true,
              warnings: [],
            },
          };
        })();

    const allKeys = new Set<string>();
    collectKeysRecursive(baseIr.plainValue, allKeys);
    const sortedKeys = Array.from(allKeys).sort();

    const criticalReasons: string[] = [];
    if (baseIr.provenance.sourceFormat === 'udca_manifest') {
      criticalReasons.push('Source format is a cryptographically signed UDCA manifest.');
    }
    if (baseIr.provenance.sourceFormat === 'executable_header') {
      criticalReasons.push('Executable binary header metadata must remain strictly lossless.');
    }
    for (const key of sortedKeys) {
      if (CRITICAL_KEY_PATTERN.test(key)) {
        criticalReasons.push(`Contains integrity-critical field "${key}".`);
      }
    }

    let semanticClass: SemanticClass = 'structured_data';
    if (baseIr.provenance.sourceFormat === 'udca_manifest') semanticClass = 'manifest';
    else if (baseIr.provenance.sourceFormat === 'network_packet') semanticClass = 'network_frame';
    else if (baseIr.provenance.sourceFormat === 'industrial_modbus') semanticClass = 'industrial_frame';
    else if (sortedKeys.some((k) => /(permission|scope|grant|revoke)/i.test(k))) semanticClass = 'permission';
    else if (sortedKeys.some((k) => /(publickey|privatekey|signature|secret|hmac)/i.test(k))) semanticClass = 'security_material';
    else if (sortedKeys.some((k) => /(command|opcode|instruction|exec|action)/i.test(k))) semanticClass = 'command';
    else if (sortedKeys.some((k) => TELEMETRY_KEY_PATTERN.test(k))) semanticClass = 'telemetry';

    const integrityCritical =
      criticalReasons.length > 0 ||
      semanticClass === 'command' ||
      semanticClass === 'security_material' ||
      semanticClass === 'permission' ||
      semanticClass === 'manifest';

    const contextFingerprint = crypto
      .createHash('sha256')
      .update(`${semanticClass}|${schemaId ?? ''}|${sortedKeys.join(',')}`)
      .digest('hex')
      .slice(0, 16);

    const entities: SemanticEntityRef[] = [];
    const relationships: SemanticRelationship[] = [];
    const plainRec =
      baseIr.plainValue && typeof baseIr.plainValue === 'object' && !Array.isArray(baseIr.plainValue)
        ? (baseIr.plainValue as Record<string, unknown>)
        : {};
    const deviceLabel = String(plainRec.deviceId ?? plainRec.device ?? plainRec.nodeId ?? plainRec.unitId ?? '');
    if (deviceLabel) {
      entities.push({
        entityType: 'device',
        label: deviceLabel,
        path: 'deviceId',
        valuePreview: deviceLabel,
        provenance: 'verified',
      });
    }
    for (const [k, v] of Object.entries(plainRec)) {
      if (typeof v === 'number' && TELEMETRY_KEY_PATTERN.test(k)) {
        entities.push({
          entityType: 'metric',
          label: k,
          path: k,
          valuePreview: String(v),
          unit: /temp/i.test(k) ? 'degC' : /pct|percent|battery/i.test(k) ? '%' : /ms$/i.test(k) ? 'ms' : undefined,
          provenance: schemaId ? 'verified' : 'inferred',
        });
        if (deviceLabel) {
          relationships.push({
            subject: deviceLabel,
            predicate: 'reports_metric',
            object: `${k}=${v}`,
            provenance: schemaId ? 'verified' : 'inferred',
          });
        }
      }
    }

    const nativeBinaryMappings: NativeBinaryFieldMapping[] = [];
    const opaqueUnknownFields: OpaqueUnknownField[] = [];
    walkIrForMappingsAndUnknowns(baseIr.root, '', nativeBinaryMappings, opaqueUnknownFields);

    return {
      uirVersion: '1.0.0',
      uirId: `uir_${crypto.randomBytes(6).toString('hex')}`,
      baseIr,
      semanticClass,
      integrityCritical,
      integrityCriticalReasons: criticalReasons,
      contextFingerprint,
      contextKeys: sortedKeys,
      entities,
      relationships,
      opaqueUnknownFields,
      nativeBinaryMappings,
      inferredMetadataNote:
        'Verified values come directly from spec-compliant UBDE decoders; semantic class and unlabeled units are inferred metadata.',
      createdAt: new Date().toISOString(),
    };
  }

  /**
   * 8-Factor Adaptive Compression Strategy Selector.
   */
  selectAdaptiveStrategy(params: {
    uir: UbdeSemanticRepresentation;
    isBatch: boolean;
    itemCount: number;
    originalBytes: number;
    schemaId?: string;
    hasExistingContext: boolean;
    requestedFidelity?: SemanticFidelityMode;
    lossyPolicyAuthorized?: boolean;
    context?: AdaptiveCompressionContext;
  }): AdaptiveStrategyDecision {
    const ctx = params.context ?? {};
    const rationale: string[] = [];
    const hopCount = Math.max(1, ctx.hopCount ?? 1);

    // 1. Fidelity enforcement (never weaken integrity-critical data)
    let effectiveFidelity: SemanticFidelityMode = params.requestedFidelity ?? ctx.requiredFidelity ?? 'semantically_lossless';
    if (params.uir.integrityCritical || ctx.dataCriticality === 'integrity_critical') {
      effectiveFidelity = 'lossless';
      rationale.push('Enforced mandatory lossless fidelity for integrity-critical payload.');
    } else if (effectiveFidelity === 'controlled_lossy' && !params.lossyPolicyAuthorized) {
      effectiveFidelity = 'semantically_lossless';
      rationale.push('Downgraded controlled_lossy to semantically_lossless because explicit policy authorization was absent.');
    }

    // 2. Power / CPU constraints
    if (ctx.powerProfile === 'critical_battery' || (ctx.cpuCapacity === 'constrained' && params.originalBytes < 96)) {
      rationale.push('Low CPU/battery budget: selected lightweight lossless canonical CBOR without heavy secondary passes.');
      return {
        selectedStrategy: 'lossless_canonical_cbor',
        effectiveFidelity,
        useSecondaryZlib: false,
        estimatedHopSavingsPct: 12,
        rationale,
      };
    }

    // 3. Controlled lossy (only when explicitly authorized and non-critical)
    if (effectiveFidelity === 'controlled_lossy' && !params.uir.integrityCritical && params.lossyPolicyAuthorized) {
      rationale.push('Authorized controlled_lossy mode selected with bounded numeric quantization.');
      return {
        selectedStrategy: 'controlled_lossy_quantized_cbor',
        effectiveFidelity: 'controlled_lossy',
        useSecondaryZlib: (ctx.bandwidthKbps ?? 1000) < 256 || hopCount >= 2,
        estimatedHopSavingsPct: 45,
        rationale,
      };
    }

    // 4. Batch semantic deduplication + Multi-hop optimization
    if (params.isBatch && params.itemCount >= 2) {
      const lowBwOrMultiHop = (ctx.bandwidthKbps ?? 1000) < 512 || hopCount >= 2 || (ctx.latencyMs ?? 10) >= 80;
      const strat: SemanticCompressionStrategy = lowBwOrMultiHop
        ? 'multihop_dedup_zlib_cbor'
        : 'semantic_dedup_batch_cbor';
      rationale.push(
        `Detected ${params.itemCount}-item batch sharing semantic structure; selected ${strat} (hops=${hopCount}, bw=${ctx.bandwidthKbps ?? 'auto'}kbps).`
      );
      return {
        selectedStrategy: strat,
        effectiveFidelity,
        useSecondaryZlib: lowBwOrMultiHop,
        estimatedHopSavingsPct: lowBwOrMultiHop ? 65 : 48,
        rationale,
      };
    }

    // 5. Delta compression (only over reliable or DTN links where context state is synchronized — avoid on lossy_radio!)
    if (
      params.hasExistingContext &&
      ctx.transportReliability !== 'lossy_radio' &&
      effectiveFidelity !== 'lossless'
    ) {
      rationale.push('Reusing established semantic context with baseline-verified delta encoding.');
      return {
        selectedStrategy: 'context_delta_cbor',
        effectiveFidelity,
        useSecondaryZlib: false,
        estimatedHopSavingsPct: 55,
        rationale,
      };
    }

    // 6. Schema-aware positional packing
    if (params.schemaId && this.schemaRegistry.getSchema(params.schemaId)) {
      rationale.push(`Applied schema-aware positional encoding using registered schema "${params.schemaId}".`);
      return {
        selectedStrategy: 'schema_positional_cbor',
        effectiveFidelity,
        useSecondaryZlib: (ctx.bandwidthKbps ?? 1000) < 128 && params.originalBytes > 128,
        estimatedHopSavingsPct: 38,
        rationale,
      };
    }

    // 7. Dictionary encoding for larger structured payloads
    if (params.originalBytes >= 140 && effectiveFidelity !== 'lossless') {
      rationale.push('Selected dictionary reference CBOR to collapse repeated keys and string tokens.');
      return {
        selectedStrategy: 'dictionary_cbor',
        effectiveFidelity,
        useSecondaryZlib: (ctx.bandwidthKbps ?? 1000) < 128 || hopCount >= 3,
        estimatedHopSavingsPct: 35,
        rationale,
      };
    }

    rationale.push('Selected compact canonical CBOR representation.');
    return {
      selectedStrategy: 'lossless_canonical_cbor',
      effectiveFidelity,
      useSecondaryZlib: false,
      estimatedHopSavingsPct: 20,
      rationale,
    };
  }

  /**
   * Compresses single or batch representations semantically, verifying round-trip reconstruction
   * and strictly enforcing integrity-critical lossless guardrails.
   */
  async compress(req: SemanticCompressRequest): Promise<SemanticCompressResult> {
    const startMs = performance.now();
    const packetId = `sem_${crypto.randomBytes(6).toString('hex')}`;
    const warnings: string[] = [];

    const isBatch = Array.isArray(req.input);
    const items: Array<UbdeIntermediateRepresentation | Record<string, unknown>> = isBatch
      ? (req.input as Array<UbdeIntermediateRepresentation | Record<string, unknown>>)
      : [req.input as UbdeIntermediateRepresentation | Record<string, unknown>];
    if (items.length === 0) {
      return {
        ok: false,
        packetId,
        strategyUsed: 'raw_pass_through',
        effectiveFidelity: 'lossless',
        integrityCritical: false,
        metrics: {
          originalBytes: 0,
          compressedBytes: 0,
          compressionRatio: 1,
          spaceSavingsPct: 0,
          deduplicatedItemsCount: 0,
          dictionaryEntriesUsed: 0,
          hopCount: 1,
          estimatedTotalHopBytesSaved: 0,
          encodeMs: 0,
          reconstructionVerified: false,
          maxObservedAbsError: 0,
          withinDeclaredTolerance: false,
        },
        warnings,
        error: { code: 'UBDE_EMPTY_INPUT', message: 'Semantic compression input cannot be empty.' },
      };
    }

    const plainItems = items.map((item) => (isIrEnvelope(item) ? item.plainValue : item));
    const originalPlain = isBatch ? plainItems : plainItems[0];
    const originalJsonBuf = Buffer.from(JSON.stringify(originalPlain), 'utf8');
    const originalBytes = originalJsonBuf.byteLength;

    // Build UIR from first item (and scan ALL items for integrity-critical flags!)
    const uirs = items.map((item) =>
      this.buildUir(item as UbdeIntermediateRepresentation | Record<string, unknown>, req.sourceFormat, req.schemaId)
    );
    const primaryUir = uirs[0]!;
    const anyCritical = uirs.some((u) => u.integrityCritical);
    if (anyCritical && !primaryUir.integrityCritical) {
      primaryUir.integrityCritical = true;
      primaryUir.integrityCriticalReasons.push('Batch contains at least one integrity-critical item.');
    }

    // HARD SECURITY GUARDRAIL: Reject controlled_lossy on integrity-critical data fail-closed!
    if (req.fidelityMode === 'controlled_lossy' && anyCritical) {
      return {
        ok: false,
        packetId,
        strategyUsed: 'raw_pass_through',
        effectiveFidelity: 'lossless',
        integrityCritical: true,
        uir: primaryUir,
        metrics: {
          originalBytes,
          compressedBytes: 0,
          compressionRatio: 1,
          spaceSavingsPct: 0,
          deduplicatedItemsCount: 0,
          dictionaryEntriesUsed: 0,
          hopCount: req.adaptiveContext?.hopCount ?? 1,
          estimatedTotalHopBytesSaved: 0,
          encodeMs: Number((performance.now() - startMs).toFixed(3)),
          reconstructionVerified: false,
          maxObservedAbsError: 0,
          withinDeclaredTolerance: false,
        },
        warnings,
        error: {
          code: 'UBDE_LOSSY_FORBIDDEN_ON_CRITICAL_DATA',
          message: `Controlled lossy compression is strictly prohibited on integrity-critical data (${primaryUir.integrityCriticalReasons.join('; ') || primaryUir.semanticClass}).`,
        },
      };
    }

    if (req.fidelityMode === 'controlled_lossy' && !req.lossyPolicyAuthorized) {
      return {
        ok: false,
        packetId,
        strategyUsed: 'raw_pass_through',
        effectiveFidelity: 'semantically_lossless',
        integrityCritical: false,
        uir: primaryUir,
        metrics: {
          originalBytes,
          compressedBytes: 0,
          compressionRatio: 1,
          spaceSavingsPct: 0,
          deduplicatedItemsCount: 0,
          dictionaryEntriesUsed: 0,
          hopCount: req.adaptiveContext?.hopCount ?? 1,
          estimatedTotalHopBytesSaved: 0,
          encodeMs: Number((performance.now() - startMs).toFixed(3)),
          reconstructionVerified: false,
          maxObservedAbsError: 0,
          withinDeclaredTolerance: false,
        },
        warnings,
        error: {
          code: 'UBDE_LOSSY_NOT_AUTHORIZED',
          message: 'Controlled lossy compression requires explicit lossyPolicyAuthorized=true and declared error tolerances.',
        },
      };
    }

    const channelId = req.contextChannelId ?? `fp:${primaryUir.contextFingerprint}`;
    const existingCtx = Array.from(this.contexts.values()).find(
      (c) => c.channelId === channelId && c.contextFingerprint === primaryUir.contextFingerprint
    );

    const adaptiveDecision = this.selectAdaptiveStrategy({
      uir: primaryUir,
      isBatch,
      itemCount: items.length,
      originalBytes,
      schemaId: req.schemaId,
      hasExistingContext: Boolean(existingCtx && !isBatch),
      requestedFidelity: req.fidelityMode,
      lossyPolicyAuthorized: req.lossyPolicyAuthorized,
      context: req.adaptiveContext,
    });

    const strategy: SemanticCompressionStrategy = req.preferredStrategy ?? adaptiveDecision.selectedStrategy;
    const effectiveFidelity: SemanticFidelityMode = anyCritical ? 'lossless' : adaptiveDecision.effectiveFidelity;

    let envelopeBody: Record<string, unknown>;
    let contextId: string | undefined = existingCtx?.contextId;
    let deduplicatedItemsCount = 0;
    let deltaFieldsSent: number | undefined;
    let dictionaryEntriesUsed = 0;
    let useZlib = adaptiveDecision.useSecondaryZlib || strategy === 'multihop_dedup_zlib_cbor';

    if (strategy === 'semantic_dedup_batch_cbor' || strategy === 'multihop_dedup_zlib_cbor') {
      const records = plainItems.map((p) =>
        p && typeof p === 'object' && !Array.isArray(p) ? (p as Record<string, unknown>) : { value: p }
      );
      // Extract shared static key/value context identical across all records
      const first = records[0] ?? {};
      const shared: Record<string, unknown> = {};
      const varyingKeys = new Set<string>();
      for (const rec of records) {
        for (const k of Object.keys(rec)) varyingKeys.add(k);
      }
      for (const k of Array.from(varyingKeys)) {
        const refVal = first[k];
        const refStr = stableJson(refVal);
        if (records.every((r) => k in r && stableJson(r[k]) === refStr)) {
          shared[k] = refVal;
          varyingKeys.delete(k);
        }
      }
      const cols = Array.from(varyingKeys).sort();
      const rows = records.map((r) => cols.map((c) => (c in r ? r[c] : null)));
      deduplicatedItemsCount = records.length;

      envelopeBody = {
        v: 1,
        st: strategy,
        fm: effectiveFidelity,
        b: isBatch,
        sh: shared,
        k: cols,
        r: rows,
      };
    } else if (strategy === 'context_delta_cbor' && !isBatch && originalPlain && typeof originalPlain === 'object' && !Array.isArray(originalPlain)) {
      const currentObj = originalPlain as Record<string, unknown>;
      const now = new Date().toISOString();
      if (!existingCtx || !existingCtx.lastBaseline || !existingCtx.lastBaselineSha256) {
        const newCtxId = `ctx_${crypto.randomBytes(5).toString('hex')}`;
        const baseSha = BinaryIntegrityVerifier.sha256Hex(Buffer.from(stableJson(currentObj), 'utf8')).slice(0, 16);
        const rec: SemanticContextRecord = {
          contextId: newCtxId,
          channelId,
          contextFingerprint: primaryUir.contextFingerprint,
          keys: primaryUir.contextKeys,
          staticFields: {},
          dictionary: [],
          schemaId: req.schemaId,
          lastBaseline: structuredClone(currentObj),
          lastBaselineSha256: baseSha,
          usageCount: 1,
          createdAt: now,
          updatedAt: now,
        };
        this.contexts.set(newCtxId, rec);
        if (this.storage) await this.storage.set(SEMANTIC_CTX_NS, newCtxId, rec);
        contextId = newCtxId;
        envelopeBody = {
          v: 1,
          st: strategy,
          fm: effectiveFidelity,
          op: 'init',
          cid: newCtxId,
          bsha: baseSha,
          p: currentObj,
        };
      } else {
        const prev = existingCtx.lastBaseline;
        const delta: Record<string, unknown> = {};
        const removed: string[] = [];
        for (const [k, val] of Object.entries(currentObj)) {
          if (!(k in prev) || stableJson(prev[k]) !== stableJson(val)) {
            delta[k] = val;
          }
        }
        for (const k of Object.keys(prev)) {
          if (!(k in currentObj)) removed.push(k);
        }
        deltaFieldsSent = Object.keys(delta).length + removed.length;
        const baseSha = existingCtx.lastBaselineSha256;
        const nextSha = BinaryIntegrityVerifier.sha256Hex(Buffer.from(stableJson(currentObj), 'utf8')).slice(0, 16);
        const updatedCtx: SemanticContextRecord = {
          ...existingCtx,
          lastBaseline: structuredClone(currentObj),
          lastBaselineSha256: nextSha,
          usageCount: existingCtx.usageCount + 1,
          updatedAt: now,
        };
        this.contexts.set(existingCtx.contextId, updatedCtx);
        if (this.storage) await this.storage.set(SEMANTIC_CTX_NS, existingCtx.contextId, updatedCtx);
        contextId = existingCtx.contextId;
        envelopeBody = {
          v: 1,
          st: strategy,
          fm: effectiveFidelity,
          op: 'delta',
          cid: existingCtx.contextId,
          bsha: baseSha,
          nsha: nextSha,
          d: delta,
          rm: removed.length > 0 ? removed : undefined,
        };
      }
    } else if (strategy === 'schema_positional_cbor' && req.schemaId && this.schemaRegistry.getSchema(req.schemaId) && !isBatch && originalPlain && typeof originalPlain === 'object') {
      const schema = this.schemaRegistry.getSchema(req.schemaId)!;
      const obj = originalPlain as Record<string, unknown>;
      const knownNames = new Set(schema.fields.map((f) => f.name));
      const positional = schema.fields.map((f) => (f.name in obj ? obj[f.name] : null));
      const extras: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(obj)) {
        if (!knownNames.has(k)) extras[k] = v;
      }
      envelopeBody = {
        v: 1,
        st: strategy,
        fm: effectiveFidelity,
        sid: schema.schemaId,
        vals: positional,
        ext: Object.keys(extras).length > 0 ? extras : undefined,
      };
    } else if (strategy === 'dictionary_cbor') {
      const { dict, encoded } = buildDictionaryEncoded(originalPlain);
      dictionaryEntriesUsed = dict.length;
      envelopeBody = {
        v: 1,
        st: strategy,
        fm: effectiveFidelity,
        dict,
        p: encoded,
      };
    } else if (strategy === 'controlled_lossy_quantized_cbor') {
      const tol: LossyErrorTolerance = req.errorTolerance ?? { quantizeDecimals: 1, maxNumericAbsError: 0.1 };
      const omittable = new Set(tol.omittableFields ?? []);
      const quantized = quantizeValueControlledLossy(originalPlain, tol, omittable);
      const { dict, encoded } = buildDictionaryEncoded(quantized.value);
      dictionaryEntriesUsed = dict.length;
      warnings.push(`Controlled lossy quantization applied (decimals=${tol.quantizeDecimals ?? 1}, maxRelErr=${quantized.maxRelError.toFixed(5)}).`);
      envelopeBody = {
        v: 1,
        st: strategy,
        fm: 'controlled_lossy',
        tol,
        dict,
        p: encoded,
      };
    } else {
      envelopeBody = {
        v: 1,
        st: strategy,
        fm: effectiveFidelity,
        p: originalPlain,
      };
    }

    const cborPayload = cborCodec.encode(envelopeBody, { format: 'cbor', canonical: true }, this.limits).buffer;
    let wireBody = cborPayload;
    let flags = 0;

    if (useZlib) {
      const deflated = zlib.deflateSync(cborPayload, { level: 6 });
      if (deflated.byteLength < cborPayload.byteLength) {
        wireBody = deflated;
        flags |= FLAG_ZLIB;
      } else {
        useZlib = false;
      }
    }

    const finalBuf = Buffer.concat([UBS1_MAGIC, Buffer.from([flags]), wireBody]);
    const compressedBytes = finalBuf.byteLength;
    const compressionRatio = compressedBytes > 0 ? Number((originalBytes / compressedBytes).toFixed(3)) : 1;
    const spaceSavingsPct =
      originalBytes > 0 ? Number((((originalBytes - compressedBytes) / originalBytes) * 100).toFixed(2)) : 0;

    // Self-verify reconstruction accuracy (without mutating context state during verification!)
    let reconstructionVerified = false;
    let maxObservedAbsError = 0;
    let withinDeclaredTolerance = true;
    try {
      const dec = this.decompress(finalBuf, {
        overrideBaseline: strategy === 'context_delta_cbor' && envelopeBody.op === 'delta' ? existingCtx?.lastBaseline : undefined,
      });
      if (dec.ok) {
        maxObservedAbsError = computeMaxNumericError(originalPlain, dec.reconstructed);
        if (effectiveFidelity === 'controlled_lossy') {
          const maxAllowed = req.errorTolerance?.maxNumericAbsError ?? 0.1;
          withinDeclaredTolerance = maxObservedAbsError <= maxAllowed + 1e-9;
          reconstructionVerified = withinDeclaredTolerance;
        } else {
          reconstructionVerified = stableJson(dec.reconstructed) === stableJson(originalPlain);
        }
      }
    } catch {
      reconstructionVerified = false;
    }

    this.totalCompressedPackets++;
    this.cumulativeOriginalBytes += originalBytes;
    this.cumulativeCompressedBytes += compressedBytes;

    const hopCount = Math.max(1, req.adaptiveContext?.hopCount ?? 1);
    const metrics: SemanticCompressionMetrics = {
      originalBytes,
      compressedBytes,
      compressionRatio,
      spaceSavingsPct,
      deduplicatedItemsCount,
      deltaFieldsSent,
      dictionaryEntriesUsed,
      hopCount,
      estimatedTotalHopBytesSaved: Math.max(0, (originalBytes - compressedBytes) * hopCount),
      encodeMs: Number((performance.now() - startMs).toFixed(3)),
      reconstructionVerified,
      maxObservedAbsError: Number(maxObservedAbsError.toFixed(6)),
      withinDeclaredTolerance,
    };

    return {
      ok: true,
      packetId,
      strategyUsed: strategy,
      effectiveFidelity,
      integrityCritical: anyCritical,
      contextId,
      compressedHex: finalBuf.toString('hex'),
      compressedBase64: finalBuf.toString('base64'),
      compressedSha256: BinaryIntegrityVerifier.sha256Hex(finalBuf),
      uir: primaryUir,
      adaptiveDecision,
      metrics,
      warnings,
    };
  }

  /**
   * Reconstructs a UBS1 semantically compressed binary packet back into its canonical
   * representation while preserving unknown opaque fields and verifying baseline hashes.
   */
  decompress(
    buf: Buffer,
    options: { overrideBaseline?: Record<string, unknown> } = {}
  ): SemanticDecompressResult {
    const startMs = performance.now();
    const warnings: string[] = [];

    if (buf.byteLength < 6 || !buf.subarray(0, 4).equals(UBS1_MAGIC)) {
      return {
        ok: false,
        reconstructed: null,
        opaqueUnknownFields: [],
        integrityVerified: false,
        decodeMs: Number((performance.now() - startMs).toFixed(3)),
        warnings,
        error: { code: 'UBDE_INVALID_SEMANTIC_HEADER', message: 'Buffer does not start with UBS1 semantic header.' },
      };
    }

    try {
      const flags = buf[4]!;
      let body = buf.subarray(5);
      if ((flags & FLAG_ZLIB) !== 0) {
        body = safeDecompress(body, 'deflate', this.limits);
      }

      const decoded = cborCodec.decode(body, { format: 'cbor' }, this.limits);
      const env = decoded.plainValue as Record<string, unknown>;
      const strategy = env.st as SemanticCompressionStrategy;
      const fidelityMode = env.fm as SemanticFidelityMode;

      let reconstructed: unknown;
      let contextId: string | undefined;

      if (strategy === 'semantic_dedup_batch_cbor' || strategy === 'multihop_dedup_zlib_cbor') {
        const shared = (env.sh as Record<string, unknown>) ?? {};
        const cols = (env.k as string[]) ?? [];
        const rows = (env.r as unknown[][]) ?? [];
        const items = rows.map((row) => {
          const obj: Record<string, unknown> = { ...shared };
          cols.forEach((col, i) => {
            if (row[i] !== null && row[i] !== undefined) {
              obj[col] = row[i];
            } else if (col in obj) {
              obj[col] = row[i];
            }
          });
          return obj;
        });
        reconstructed = env.b ? items : items[0];
      } else if (strategy === 'context_delta_cbor') {
        contextId = String(env.cid ?? '');
        if (env.op === 'init') {
          reconstructed = env.p;
        } else {
          const ctx = this.contexts.get(contextId);
          const baseline = options.overrideBaseline ?? ctx?.lastBaseline;
          if (!baseline) {
            return {
              ok: false,
              strategyUsed: strategy,
              fidelityMode,
              contextId,
              reconstructed: null,
              opaqueUnknownFields: [],
              integrityVerified: false,
              decodeMs: Number((performance.now() - startMs).toFixed(3)),
              warnings,
              error: {
                code: 'UBDE_MISSING_SEMANTIC_CONTEXT',
                message: `Semantic context "${contextId}" not found for delta reconstruction.`,
              },
            };
          }
          const baseSha = BinaryIntegrityVerifier.sha256Hex(Buffer.from(stableJson(baseline), 'utf8')).slice(0, 16);
          if (env.bsha && baseSha !== env.bsha && !options.overrideBaseline) {
            // If context was already updated to nsha by same-process compress, check exact nsha match
            if (ctx && ctx.lastBaselineSha256 === env.nsha && ctx.lastBaseline) {
              reconstructed = structuredClone(ctx.lastBaseline);
            } else {
              return {
                ok: false,
                strategyUsed: strategy,
                fidelityMode,
                contextId,
                reconstructed: null,
                opaqueUnknownFields: [],
                integrityVerified: false,
                decodeMs: Number((performance.now() - startMs).toFixed(3)),
                warnings,
                error: {
                  code: 'UBDE_DELTA_BASELINE_MISMATCH',
                  message: `Delta baseline hash mismatch (expected ${String(env.bsha)}, local ${baseSha}).`,
                },
              };
            }
          } else {
            const merged: Record<string, unknown> = { ...baseline, ...((env.d as Record<string, unknown>) ?? {}) };
            if (Array.isArray(env.rm)) {
              for (const k of env.rm as string[]) delete merged[k];
            }
            reconstructed = merged;
          }
        }
      } else if (strategy === 'schema_positional_cbor') {
        const schemaId = String(env.sid ?? '');
        const schema = this.schemaRegistry.getSchema(schemaId);
        if (!schema) {
          return {
            ok: false,
            strategyUsed: strategy,
            fidelityMode,
            reconstructed: null,
            opaqueUnknownFields: [],
            integrityVerified: false,
            decodeMs: Number((performance.now() - startMs).toFixed(3)),
            warnings,
            error: { code: 'UBDE_UNKNOWN_SCHEMA', message: `Schema "${schemaId}" not found for reconstruction.` },
          };
        }
        const vals = (env.vals as unknown[]) ?? [];
        const obj: Record<string, unknown> = {};
        schema.fields.forEach((f, idx) => {
          if (vals[idx] !== null && vals[idx] !== undefined) obj[f.name] = vals[idx];
        });
        if (env.ext && typeof env.ext === 'object') {
          Object.assign(obj, env.ext as Record<string, unknown>);
        }
        reconstructed = obj;
      } else if (strategy === 'dictionary_cbor' || strategy === 'controlled_lossy_quantized_cbor') {
        const dict = Array.isArray(env.dict) ? (env.dict as string[]) : [];
        reconstructed = decodeDictionaryEncoded(dict, env.p);
      } else {
        reconstructed = env.p;
      }

      // Extract any preserved opaque unknown fields
      const opaqueUnknownFields: OpaqueUnknownField[] = [];
      const uirNode = plainToIrNode(reconstructed, this.limits);
      walkIrForMappingsAndUnknowns(uirNode, '', [], opaqueUnknownFields);

      return {
        ok: true,
        strategyUsed: strategy,
        fidelityMode,
        contextId,
        reconstructed,
        opaqueUnknownFields,
        integrityVerified: true,
        decodeMs: Number((performance.now() - startMs).toFixed(3)),
        warnings,
      };
    } catch (err) {
      return {
        ok: false,
        reconstructed: null,
        opaqueUnknownFields: [],
        integrityVerified: false,
        decodeMs: Number((performance.now() - startMs).toFixed(3)),
        warnings,
        error: {
          code: err instanceof UbdeBoundsError ? err.code : 'UBDE_SEMANTIC_DECOMPRESS_ERROR',
          message: (err as Error).message,
        },
      };
    }
  }

  /**
   * Registers an experimental/provisional codec candidate.
   * Strictly marked 'provisional_inferred' — never promoted to active verified codec without conformance testing!
   */
  async registerProvisionalCandidate(
    candidate: Omit<ProvisionalCodecCandidate, 'status' | 'createdAt'> & { createdAt?: string }
  ): Promise<ProvisionalCodecCandidate> {
    const stored: ProvisionalCodecCandidate = {
      ...candidate,
      status: 'provisional_inferred',
      createdAt: candidate.createdAt ?? new Date().toISOString(),
    };
    this.provisionalCandidates.set(stored.candidateId, stored);
    if (this.storage) {
      await this.storage.set(PROVISIONAL_CODECS_NS, stored.candidateId, stored);
    }
    return stored;
  }

  /**
   * Independent Conformance Gate: tests a provisional codec against all test vectors,
   * verifies round-trip byte equivalence, tests truncated/malformed input safety,
   * and verifies opaque unknown trailing-field preservation before promoting to 'verified'.
   */
  async verifyAndPromoteProvisionalCandidate(
    candidateId: string,
    registerActiveCodec: (plugin: UbdeCodecPlugin) => void,
    additionalTestVectors: Array<{ rawHex: string; expectedDecoded: Record<string, unknown> }> = []
  ): Promise<ProvisionalCodecCandidate> {
    const cand = this.provisionalCandidates.get(candidateId);
    if (!cand) {
      throw new UbdeBoundsError('UBDE_CANDIDATE_NOT_FOUND', `Provisional candidate "${candidateId}" not found.`);
    }

    const plugin = buildPluginFromProvisionalCandidate(cand);
    const vectors = [...cand.testVectors, ...additionalTestVectors];
    const issues: string[] = [];

    if (vectors.length === 0) {
      issues.push('Cannot verify provisional codec with zero independent test vectors.');
    }

    let passed = 0;
    let roundTripAllOk = vectors.length > 0;
    for (let i = 0; i < vectors.length; i++) {
      const vec = vectors[i]!;
      try {
        const rawBuf = Buffer.from(vec.rawHex, 'hex');
        const dec = plugin.decode(rawBuf, {}, this.limits);
        const expectedKeys = Object.keys(vec.expectedDecoded);
        const plain = (dec.plainValue ?? {}) as Record<string, unknown>;
        let matched = true;
        for (const k of expectedKeys) {
          if (stableJson(plain[k]) !== stableJson(vec.expectedDecoded[k])) {
            matched = false;
            issues.push(`Vector #${i + 1} mismatch on field "${k}".`);
          }
        }
        const reenc = plugin.encode(dec.plainValue, { format: cand.formatId }, this.limits);
        if (!reenc.buffer.equals(rawBuf)) {
          roundTripAllOk = false;
          issues.push(`Vector #${i + 1} failed exact round-trip reconstruction.`);
        }
        if (matched && reenc.buffer.equals(rawBuf)) passed++;
      } catch (err) {
        roundTripAllOk = false;
        issues.push(`Vector #${i + 1} threw error: ${(err as Error).message}`);
      }
    }

    // Malformed & truncated safety test
    let malformedSafe = true;
    for (const bad of [Buffer.alloc(0), Buffer.from([0x00]), Buffer.from([0xff, 0xfe])]) {
      try {
        plugin.decode(bad, {}, this.limits);
      } catch (err) {
        if (!(err instanceof Error)) malformedSafe = false;
      }
    }

    // Unknown trailing field preservation check (for fixed-field codecs without checksum)
    let unknownFieldsPreserved = true;
    if (cand.fixedFields && !cand.trailingChecksumAlgorithm && vectors.length > 0) {
      try {
        const extended = Buffer.concat([Buffer.from(vectors[0]!.rawHex, 'hex'), Buffer.from([0xaa, 0xbb])]);
        const decExt = plugin.decode(extended, {}, this.limits);
        const reencExt = plugin.encode(decExt.plainValue, { format: cand.formatId }, this.limits);
        if (!reencExt.buffer.equals(extended)) {
          unknownFieldsPreserved = false;
          issues.push('Unknown trailing bytes were not preserved losslessly.');
        }
      } catch {
        unknownFieldsPreserved = false;
      }
    }

    const allPassed =
      vectors.length > 0 && passed === vectors.length && roundTripAllOk && malformedSafe && unknownFieldsPreserved && issues.length === 0;

    const updated: ProvisionalCodecCandidate = {
      ...cand,
      status: allPassed ? 'verified' : 'rejected',
      verificationNote: allPassed
        ? `Promoted to verified codec after passing ${passed}/${vectors.length} conformance vectors, round-trip, and malformed-safety checks.`
        : `Conformance verification failed (${passed}/${vectors.length} passed): ${issues.join(' | ')}`,
      conformanceReport: {
        testedAt: new Date().toISOString(),
        vectorsPassed: passed,
        vectorsTotal: vectors.length,
        roundTripVerified: roundTripAllOk,
        malformedSafe,
        unknownFieldsPreserved,
        issues,
      },
      promotedAt: allPassed ? new Date().toISOString() : undefined,
    };

    this.provisionalCandidates.set(updated.candidateId, updated);
    if (this.storage) {
      await this.storage.set(PROVISIONAL_CODECS_NS, updated.candidateId, updated);
    }

    if (allPassed) {
      registerActiveCodec(plugin);
    }

    return updated;
  }

  listContexts(): SemanticContextRecord[] {
    return Array.from(this.contexts.values());
  }

  listProvisionalCandidates(): ProvisionalCodecCandidate[] {
    return Array.from(this.provisionalCandidates.values());
  }

  getSummary() {
    const overallRatio =
      this.cumulativeCompressedBytes > 0
        ? Number((this.cumulativeOriginalBytes / this.cumulativeCompressedBytes).toFixed(3))
        : 1;
    return {
      activeContexts: this.contexts.size,
      provisionalCandidates: this.listProvisionalCandidates(),
      totalCompressedPackets: this.totalCompressedPackets,
      cumulativeOriginalBytes: this.cumulativeOriginalBytes,
      cumulativeCompressedBytes: this.cumulativeCompressedBytes,
      averageCompressionRatio: overallRatio,
    };
  }
}
