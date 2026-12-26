import { SignedUdcaNodeManifest } from '../udca/types.js';
import { verifySignedNodeManifest } from '../udca/identity.js';
import { EXTENDED_UBDE_CODECS, parseModbusRtuFrames } from './extended-codecs.js';
import { ChecksumValidator } from './integrity.js';
import {
  BinaryStreamReader,
  BinaryStreamWriter,
  BitFieldProcessor,
  UbdeBoundsError,
} from './primitives.js';
import {
  DEFAULT_UBDE_SECURITY_LIMITS,
  Endianness,
  UbdeBinarySchema,
  UbdeCodecPlugin,
  UbdeDecodeOptions,
  UbdeEncodeOptions,
  UbdeIntermediateRepresentation,
  UbdeIrNode,
  UbdeRecognitionCandidate,
  UbdeSchemaField,
  UbdeSecurityLimits,
} from './types.js';

function isIrEnvelope(input: unknown): input is UbdeIntermediateRepresentation {
  return (
    typeof input === 'object' &&
    input !== null &&
    (input as UbdeIntermediateRepresentation).irVersion === '1.0.0' &&
    typeof (input as UbdeIntermediateRepresentation).root === 'object' &&
    (input as UbdeIntermediateRepresentation).root !== null
  );
}

export function plainToIrNode(
  value: unknown,
  limits: UbdeSecurityLimits = DEFAULT_UBDE_SECURITY_LIMITS,
  depth = 0
): UbdeIrNode {
  if (depth > limits.maxNestingDepth) {
    throw new UbdeBoundsError(
      'UBDE_MAX_DEPTH_EXCEEDED',
      `Data nesting exceeds maxNestingDepth (${limits.maxNestingDepth}).`
    );
  }
  if (value === null || value === undefined) {
    return { kind: 'null', value: null };
  }
  if (typeof value === 'boolean') {
    return { kind: 'boolean', value };
  }
  if (typeof value === 'bigint') {
    return { kind: 'bigint', value: value.toString(), hex: value.toString(16) };
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      return { kind: 'float', value };
    }
    if (Number.isInteger(value)) {
      return { kind: 'integer', value };
    }
    return { kind: 'float', value };
  }
  if (typeof value === 'string') {
    return { kind: 'string', value };
  }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    return { kind: 'bytes', hex: Buffer.from(value).toString('hex') };
  }
  if (Array.isArray(value)) {
    if (value.length > limits.maxCollectionItems) {
      throw new UbdeBoundsError(
        'UBDE_COLLECTION_TOO_LARGE',
        `Array length (${value.length}) exceeds maxCollectionItems (${limits.maxCollectionItems}).`
      );
    }
    return {
      kind: 'array',
      items: value.map((item) => plainToIrNode(item, limits, depth + 1)),
    };
  }
  if (typeof value === 'object') {
    const rec = value as Record<string, unknown>;
    if (typeof rec.$ubdeBytesHex === 'string') {
      return { kind: 'bytes', hex: rec.$ubdeBytesHex.replace(/^0x/i, '').toLowerCase() };
    }
    if (typeof rec.$ubdeOid === 'string') {
      return { kind: 'oid', value: rec.$ubdeOid };
    }
    if (typeof rec.$ubdeBigInt === 'string') {
      return { kind: 'bigint', value: rec.$ubdeBigInt };
    }
    const keys = Object.keys(rec);
    if (keys.length > limits.maxCollectionItems) {
      throw new UbdeBoundsError(
        'UBDE_COLLECTION_TOO_LARGE',
        `Object key count (${keys.length}) exceeds maxCollectionItems (${limits.maxCollectionItems}).`
      );
    }
    return {
      kind: 'map',
      entries: keys.map((key) => ({
        key,
        value: plainToIrNode(rec[key], limits, depth + 1),
      })),
    };
  }
  return { kind: 'string', value: String(value) };
}

export function irNodeToPlain(node: UbdeIrNode, depth = 0, maxDepth = 64): unknown {
  if (depth > maxDepth) {
    throw new UbdeBoundsError('UBDE_MAX_DEPTH_EXCEEDED', `IR traversal exceeded max depth (${maxDepth}).`);
  }
  switch (node.kind) {
    case 'null':
      return null;
    case 'boolean':
      return Boolean(node.value);
    case 'integer':
    case 'float':
      return typeof node.value === 'number' ? node.value : Number(node.value ?? 0);
    case 'bigint':
      return String(node.value ?? '0');
    case 'string':
      return String(node.value ?? '');
    case 'oid':
      return { $ubdeOid: String(node.value ?? '') };
    case 'bytes':
      return { $ubdeBytesHex: node.hex ?? '' };
    case 'tagged': {
      const inner = node.items?.[0] ? irNodeToPlain(node.items[0], depth + 1, maxDepth) : node.value ?? null;
      return { $ubdeTag: node.tag, value: inner };
    }
    case 'array':
      return (node.items ?? []).map((item) => irNodeToPlain(item, depth + 1, maxDepth));
    case 'map': {
      const obj: Record<string, unknown> = {};
      for (const entry of node.entries ?? []) {
        obj[entry.key] = irNodeToPlain(entry.value, depth + 1, maxDepth);
      }
      return obj;
    }
  }
}

function resolveRootNode(input: UbdeIntermediateRepresentation | unknown, limits: UbdeSecurityLimits): UbdeIrNode {
  return isIrEnvelope(input) ? input.root : plainToIrNode(input, limits);
}

// ============================================================================
// 1. CBOR CODEC (RFC 8949)
// ============================================================================

function decodeHalfFloat(bits: number): number {
  const sign = (bits & 0x8000) !== 0 ? -1 : 1;
  const exp = (bits >>> 10) & 0x1f;
  const mant = bits & 0x03ff;
  if (exp === 0) return sign * Math.pow(2, -14) * (mant / 1024);
  if (exp === 31) return mant === 0 ? sign * Infinity : Number.NaN;
  return sign * Math.pow(2, exp - 15) * (1 + mant / 1024);
}

function readCborArgument(reader: BinaryStreamReader, addl: number): bigint {
  if (addl < 24) return BigInt(addl);
  if (addl === 24) return BigInt(reader.readUInt8());
  if (addl === 25) return BigInt(reader.readUInt16('BE'));
  if (addl === 26) return BigInt(reader.readUInt32('BE'));
  if (addl === 27) return reader.readBigUInt64('BE');
  throw new UbdeBoundsError('UBDE_CBOR_INVALID_ADDL', `Unsupported CBOR additional info: ${addl}.`);
}

function decodeCborItem(reader: BinaryStreamReader, limits: UbdeSecurityLimits, depth: number): UbdeIrNode {
  if (depth > limits.maxNestingDepth) {
    throw new UbdeBoundsError('UBDE_MAX_DEPTH_EXCEEDED', `CBOR nesting exceeded limit (${limits.maxNestingDepth}).`);
  }
  const startOffset = reader.position;
  const initial = reader.readUInt8();
  const major = initial >>> 5;
  const addl = initial & 0x1f;

  switch (major) {
    case 0: {
      const val = readCborArgument(reader, addl);
      if (val <= BigInt(Number.MAX_SAFE_INTEGER)) {
        return { kind: 'integer', value: Number(val), byteOffset: startOffset, byteLength: reader.position - startOffset };
      }
      return { kind: 'bigint', value: val.toString(), hex: val.toString(16), byteOffset: startOffset, byteLength: reader.position - startOffset };
    }
    case 1: {
      const arg = readCborArgument(reader, addl);
      const neg = -1n - arg;
      if (neg >= BigInt(Number.MIN_SAFE_INTEGER)) {
        return { kind: 'integer', value: Number(neg), byteOffset: startOffset, byteLength: reader.position - startOffset };
      }
      return { kind: 'bigint', value: neg.toString(), byteOffset: startOffset, byteLength: reader.position - startOffset };
    }
    case 2: {
      if (addl === 31) {
        const parts: Buffer[] = [];
        let total = 0;
        let chunks = 0;
        while (true) {
          if (reader.peekUInt8() === 0xff) {
            reader.readUInt8();
            break;
          }
          if (++chunks > limits.maxCollectionItems) {
            throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', 'Indefinite CBOR byte string exceeded item limit.');
          }
          const sub = decodeCborItem(reader, limits, depth + 1);
          if (sub.kind !== 'bytes') {
            throw new UbdeBoundsError('UBDE_CBOR_MALFORMED', 'Indefinite byte string contains non-bytes chunk.');
          }
          const chunkBuf = Buffer.from(sub.hex ?? '', 'hex');
          total += chunkBuf.byteLength;
          if (total > limits.maxInputBytes) {
            throw new UbdeBoundsError('UBDE_INPUT_TOO_LARGE', 'Indefinite CBOR byte string exceeded input byte limit.');
          }
          parts.push(chunkBuf);
        }
        return {
          kind: 'bytes',
          hex: Buffer.concat(parts).toString('hex'),
          byteOffset: startOffset,
          byteLength: reader.position - startOffset,
        };
      }
      const lenBig = readCborArgument(reader, addl);
      if (lenBig > BigInt(limits.maxInputBytes)) {
        throw new UbdeBoundsError('UBDE_INPUT_TOO_LARGE', `CBOR byte string length (${lenBig}) exceeds limit.`);
      }
      const bytes = reader.readBytes(Number(lenBig));
      return { kind: 'bytes', hex: bytes.toString('hex'), byteOffset: startOffset, byteLength: reader.position - startOffset };
    }
    case 3: {
      if (addl === 31) {
        const parts: string[] = [];
        let chunks = 0;
        while (true) {
          if (reader.peekUInt8() === 0xff) {
            reader.readUInt8();
            break;
          }
          if (++chunks > limits.maxCollectionItems) {
            throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', 'Indefinite CBOR text string exceeded item limit.');
          }
          const sub = decodeCborItem(reader, limits, depth + 1);
          if (sub.kind !== 'string') {
            throw new UbdeBoundsError('UBDE_CBOR_MALFORMED', 'Indefinite text string contains non-string chunk.');
          }
          parts.push(String(sub.value ?? ''));
        }
        return { kind: 'string', value: parts.join(''), byteOffset: startOffset, byteLength: reader.position - startOffset };
      }
      const lenBig = readCborArgument(reader, addl);
      if (lenBig > BigInt(limits.maxInputBytes)) {
        throw new UbdeBoundsError('UBDE_INPUT_TOO_LARGE', `CBOR text string length (${lenBig}) exceeds limit.`);
      }
      const text = reader.readUtf8(Number(lenBig));
      return { kind: 'string', value: text, byteOffset: startOffset, byteLength: reader.position - startOffset };
    }
    case 4: {
      const items: UbdeIrNode[] = [];
      if (addl === 31) {
        while (reader.peekUInt8() !== 0xff) {
          if (items.length >= limits.maxCollectionItems) {
            throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', `CBOR array exceeded maxCollectionItems (${limits.maxCollectionItems}).`);
          }
          items.push(decodeCborItem(reader, limits, depth + 1));
        }
        reader.readUInt8();
      } else {
        const countBig = readCborArgument(reader, addl);
        if (countBig > BigInt(limits.maxCollectionItems)) {
          throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', `CBOR array length (${countBig}) exceeds maxCollectionItems.`);
        }
        const count = Number(countBig);
        for (let i = 0; i < count; i++) {
          items.push(decodeCborItem(reader, limits, depth + 1));
        }
      }
      return { kind: 'array', items, byteOffset: startOffset, byteLength: reader.position - startOffset };
    }
    case 5: {
      const entries: Array<{ key: string; value: UbdeIrNode }> = [];
      const readPair = () => {
        const k = decodeCborItem(reader, limits, depth + 1);
        const v = decodeCborItem(reader, limits, depth + 1);
        const keyStr =
          k.kind === 'string' || k.kind === 'integer' || k.kind === 'bigint' || k.kind === 'boolean'
            ? String(k.value)
            : k.kind === 'bytes'
              ? `0x${k.hex ?? ''}`
              : JSON.stringify(irNodeToPlain(k));
        entries.push({ key: keyStr, value: v });
      };
      if (addl === 31) {
        while (reader.peekUInt8() !== 0xff) {
          if (entries.length >= limits.maxCollectionItems) {
            throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', `CBOR map exceeded maxCollectionItems (${limits.maxCollectionItems}).`);
          }
          readPair();
        }
        reader.readUInt8();
      } else {
        const countBig = readCborArgument(reader, addl);
        if (countBig > BigInt(limits.maxCollectionItems)) {
          throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', `CBOR map length (${countBig}) exceeds maxCollectionItems.`);
        }
        const count = Number(countBig);
        for (let i = 0; i < count; i++) {
          readPair();
        }
      }
      return { kind: 'map', entries, byteOffset: startOffset, byteLength: reader.position - startOffset };
    }
    case 6: {
      const tagVal = readCborArgument(reader, addl);
      const taggedItem = decodeCborItem(reader, limits, depth + 1);
      return {
        kind: 'tagged',
        tag: tagVal <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(tagVal) : tagVal.toString(),
        items: [taggedItem],
        byteOffset: startOffset,
        byteLength: reader.position - startOffset,
      };
    }
    case 7: {
      if (addl === 20) return { kind: 'boolean', value: false, byteOffset: startOffset, byteLength: 1 };
      if (addl === 21) return { kind: 'boolean', value: true, byteOffset: startOffset, byteLength: 1 };
      if (addl === 22 || addl === 23) return { kind: 'null', value: null, byteOffset: startOffset, byteLength: 1 };
      if (addl === 24) {
        const simple = reader.readUInt8();
        return { kind: 'integer', value: simple, semanticType: 'cbor_simple', byteOffset: startOffset, byteLength: 2 };
      }
      if (addl === 25) {
        const half = decodeHalfFloat(reader.readUInt16('BE'));
        return { kind: 'float', value: half, byteOffset: startOffset, byteLength: 3 };
      }
      if (addl === 26) {
        const f32 = reader.readFloat32('BE');
        return { kind: 'float', value: f32, byteOffset: startOffset, byteLength: 5 };
      }
      if (addl === 27) {
        const f64 = reader.readFloat64('BE');
        return { kind: 'float', value: f64, byteOffset: startOffset, byteLength: 9 };
      }
      throw new UbdeBoundsError('UBDE_CBOR_INVALID_SIMPLE', `Invalid CBOR major 7 additional info: ${addl}.`);
    }
    default:
      throw new UbdeBoundsError('UBDE_CBOR_MALFORMED', `Unknown CBOR major type: ${major}.`);
  }
}

function writeCborTypeAndArg(writer: BinaryStreamWriter, major: number, arg: bigint): void {
  const prefix = (major & 0x07) << 5;
  if (arg < 24n) {
    writer.writeUInt8(prefix | Number(arg));
  } else if (arg <= 0xffn) {
    writer.writeUInt8(prefix | 24).writeUInt8(Number(arg));
  } else if (arg <= 0xffffn) {
    writer.writeUInt8(prefix | 25).writeUInt16(Number(arg), 'BE');
  } else if (arg <= 0xffffffffn) {
    writer.writeUInt8(prefix | 26).writeUInt32(Number(arg), 'BE');
  } else if (arg <= 0xffffffffffffffffn) {
    writer.writeUInt8(prefix | 27).writeBigUInt64(arg, 'BE');
  } else {
    throw new UbdeBoundsError('UBDE_INT_OVERFLOW', `CBOR integer exceeds 64-bit unsigned range: ${arg.toString()}`);
  }
}

function encodeCborNode(
  writer: BinaryStreamWriter,
  node: UbdeIrNode,
  limits: UbdeSecurityLimits,
  canonical: boolean,
  depth: number
): void {
  if (depth > limits.maxNestingDepth) {
    throw new UbdeBoundsError('UBDE_MAX_DEPTH_EXCEEDED', `CBOR encode nesting exceeded limit (${limits.maxNestingDepth}).`);
  }
  switch (node.kind) {
    case 'null':
      writer.writeUInt8(0xf6);
      return;
    case 'boolean':
      writer.writeUInt8(node.value ? 0xf5 : 0xf4);
      return;
    case 'integer': {
      const n = Math.trunc(Number(node.value ?? 0));
      if (n >= 0) writeCborTypeAndArg(writer, 0, BigInt(n));
      else writeCborTypeAndArg(writer, 1, BigInt(-1 - n));
      return;
    }
    case 'bigint': {
      const b = BigInt(String(node.value ?? '0'));
      if (b >= 0n) writeCborTypeAndArg(writer, 0, b);
      else writeCborTypeAndArg(writer, 1, -1n - b);
      return;
    }
    case 'float':
      writer.writeUInt8(0xfb).writeFloat64(Number(node.value ?? 0), 'BE');
      return;
    case 'string':
    case 'oid': {
      const buf = Buffer.from(String(node.value ?? ''), 'utf8');
      writeCborTypeAndArg(writer, 3, BigInt(buf.byteLength));
      writer.writeBytes(buf);
      return;
    }
    case 'bytes': {
      const buf = Buffer.from(node.hex ?? '', 'hex');
      writeCborTypeAndArg(writer, 2, BigInt(buf.byteLength));
      writer.writeBytes(buf);
      return;
    }
    case 'tagged': {
      const tagNum = typeof node.tag === 'number' ? BigInt(node.tag) : BigInt(Number(node.tag ?? 0));
      writeCborTypeAndArg(writer, 6, tagNum);
      encodeCborNode(writer, node.items?.[0] ?? { kind: 'null', value: null }, limits, canonical, depth + 1);
      return;
    }
    case 'array': {
      const items = node.items ?? [];
      if (items.length > limits.maxCollectionItems) {
        throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', 'CBOR array exceeds maxCollectionItems.');
      }
      writeCborTypeAndArg(writer, 4, BigInt(items.length));
      for (const item of items) {
        encodeCborNode(writer, item, limits, canonical, depth + 1);
      }
      return;
    }
    case 'map': {
      const entries = [...(node.entries ?? [])];
      if (entries.length > limits.maxCollectionItems) {
        throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', 'CBOR map exceeds maxCollectionItems.');
      }
      if (canonical) {
        entries.sort((a, b) => {
          const ab = Buffer.from(a.key, 'utf8');
          const bb = Buffer.from(b.key, 'utf8');
          return ab.byteLength !== bb.byteLength ? ab.byteLength - bb.byteLength : ab.compare(bb);
        });
      }
      writeCborTypeAndArg(writer, 5, BigInt(entries.length));
      for (const entry of entries) {
        const kb = Buffer.from(entry.key, 'utf8');
        writeCborTypeAndArg(writer, 3, BigInt(kb.byteLength));
        writer.writeBytes(kb);
        encodeCborNode(writer, entry.value, limits, canonical, depth + 1);
      }
      return;
    }
  }
}

export const cborCodec: UbdeCodecPlugin = {
  formatId: 'cbor',
  name: 'CBOR (RFC 8949)',
  spec: 'RFC 8949 Concise Binary Object Representation',
  supportsEncode: true,
  supportsDecode: true,
  supportsStreaming: true,
  builtIn: true,
  detect(buf: Buffer, limits: UbdeSecurityLimits): UbdeRecognitionCandidate | null {
    if (buf.byteLength < 2) return null;
    const first = buf[0]!;
    const major = first >>> 5;
    if (major !== 4 && major !== 5 && major !== 6) return null;
    try {
      const reader = new BinaryStreamReader(buf, { limits });
      const node = decodeCborItem(reader, limits, 0);
      if (reader.remaining === 0 && (node.kind === 'map' || node.kind === 'array' || node.kind === 'tagged')) {
        return {
          format: 'cbor',
          confidence: 0.86,
          reason: `Valid self-delimited CBOR ${node.kind} consuming all ${buf.byteLength} bytes.`,
        };
      }
    } catch {
      return null;
    }
    return null;
  },
  decode(buf: Buffer, _options: UbdeDecodeOptions, limits: UbdeSecurityLimits) {
    const reader = new BinaryStreamReader(buf, { limits });
    const root = decodeCborItem(reader, limits, 0);
    const warnings: string[] = [];
    if (reader.remaining > 0) {
      warnings.push(`CBOR payload had ${reader.remaining} trailing byte(s) after root item.`);
    }
    return { root, plainValue: irNodeToPlain(root), lossless: warnings.length === 0, warnings };
  },
  encode(input, options, limits) {
    const writer = new BinaryStreamWriter({ endianness: 'BE', limits });
    const root = resolveRootNode(input, limits);
    encodeCborNode(writer, root, limits, Boolean(options.canonical), 0);
    return { buffer: writer.toBuffer(), warnings: [] };
  },
};

// ============================================================================
// 2. MESSAGEPACK CODEC
// ============================================================================

function decodeMsgpackItem(reader: BinaryStreamReader, limits: UbdeSecurityLimits, depth: number): UbdeIrNode {
  if (depth > limits.maxNestingDepth) {
    throw new UbdeBoundsError('UBDE_MAX_DEPTH_EXCEEDED', `MessagePack nesting exceeded limit (${limits.maxNestingDepth}).`);
  }
  const start = reader.position;
  const b = reader.readUInt8();

  if (b <= 0x7f) return { kind: 'integer', value: b, byteOffset: start, byteLength: 1 };
  if (b >= 0xe0) return { kind: 'integer', value: b - 256, byteOffset: start, byteLength: 1 };

  // fixmap 0x80..0x8f
  if (b >= 0x80 && b <= 0x8f) {
    return decodeMsgpackMap(reader, b & 0x0f, limits, depth, start);
  }
  // fixarray 0x90..0x9f
  if (b >= 0x90 && b <= 0x9f) {
    return decodeMsgpackArray(reader, b & 0x0f, limits, depth, start);
  }
  // fixstr 0xa0..0xbf
  if (b >= 0xa0 && b <= 0xbf) {
    const len = b & 0x1f;
    return { kind: 'string', value: reader.readUtf8(len), byteOffset: start, byteLength: reader.position - start };
  }

  switch (b) {
    case 0xc0:
      return { kind: 'null', value: null, byteOffset: start, byteLength: 1 };
    case 0xc2:
      return { kind: 'boolean', value: false, byteOffset: start, byteLength: 1 };
    case 0xc3:
      return { kind: 'boolean', value: true, byteOffset: start, byteLength: 1 };
    case 0xc4: {
      const len = reader.readUInt8();
      return { kind: 'bytes', hex: reader.readBytes(len).toString('hex'), byteOffset: start, byteLength: reader.position - start };
    }
    case 0xc5: {
      const len = reader.readUInt16('BE');
      return { kind: 'bytes', hex: reader.readBytes(len).toString('hex'), byteOffset: start, byteLength: reader.position - start };
    }
    case 0xc6: {
      const len = reader.readUInt32('BE');
      if (len > limits.maxInputBytes) throw new UbdeBoundsError('UBDE_INPUT_TOO_LARGE', 'MessagePack bin32 exceeds input limit.');
      return { kind: 'bytes', hex: reader.readBytes(len).toString('hex'), byteOffset: start, byteLength: reader.position - start };
    }
    case 0xca:
      return { kind: 'float', value: reader.readFloat32('BE'), byteOffset: start, byteLength: 5 };
    case 0xcb:
      return { kind: 'float', value: reader.readFloat64('BE'), byteOffset: start, byteLength: 9 };
    case 0xcc:
      return { kind: 'integer', value: reader.readUInt8(), byteOffset: start, byteLength: 2 };
    case 0xcd:
      return { kind: 'integer', value: reader.readUInt16('BE'), byteOffset: start, byteLength: 3 };
    case 0xce:
      return { kind: 'integer', value: reader.readUInt32('BE'), byteOffset: start, byteLength: 5 };
    case 0xcf: {
      const v = reader.readBigUInt64('BE');
      return v <= BigInt(Number.MAX_SAFE_INTEGER)
        ? { kind: 'integer', value: Number(v), byteOffset: start, byteLength: 9 }
        : { kind: 'bigint', value: v.toString(), hex: v.toString(16), byteOffset: start, byteLength: 9 };
    }
    case 0xd0:
      return { kind: 'integer', value: reader.readInt8(), byteOffset: start, byteLength: 2 };
    case 0xd1:
      return { kind: 'integer', value: reader.readInt16('BE'), byteOffset: start, byteLength: 3 };
    case 0xd2:
      return { kind: 'integer', value: reader.readInt32('BE'), byteOffset: start, byteLength: 5 };
    case 0xd3: {
      const v = reader.readBigInt64('BE');
      return v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)
        ? { kind: 'integer', value: Number(v), byteOffset: start, byteLength: 9 }
        : { kind: 'bigint', value: v.toString(), byteOffset: start, byteLength: 9 };
    }
    case 0xd9: {
      const len = reader.readUInt8();
      return { kind: 'string', value: reader.readUtf8(len), byteOffset: start, byteLength: reader.position - start };
    }
    case 0xda: {
      const len = reader.readUInt16('BE');
      return { kind: 'string', value: reader.readUtf8(len), byteOffset: start, byteLength: reader.position - start };
    }
    case 0xdb: {
      const len = reader.readUInt32('BE');
      if (len > limits.maxInputBytes) throw new UbdeBoundsError('UBDE_INPUT_TOO_LARGE', 'MessagePack str32 exceeds input limit.');
      return { kind: 'string', value: reader.readUtf8(len), byteOffset: start, byteLength: reader.position - start };
    }
    case 0xdc:
      return decodeMsgpackArray(reader, reader.readUInt16('BE'), limits, depth, start);
    case 0xdd:
      return decodeMsgpackArray(reader, reader.readUInt32('BE'), limits, depth, start);
    case 0xde:
      return decodeMsgpackMap(reader, reader.readUInt16('BE'), limits, depth, start);
    case 0xdf:
      return decodeMsgpackMap(reader, reader.readUInt32('BE'), limits, depth, start);
    default:
      throw new UbdeBoundsError('UBDE_MSGPACK_UNSUPPORTED_TAG', `Unsupported MessagePack format byte: 0x${b.toString(16)}.`);
  }
}

function decodeMsgpackArray(
  reader: BinaryStreamReader,
  count: number,
  limits: UbdeSecurityLimits,
  depth: number,
  start: number
): UbdeIrNode {
  if (count > limits.maxCollectionItems) {
    throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', `MessagePack array count (${count}) exceeds maxCollectionItems.`);
  }
  const items: UbdeIrNode[] = [];
  for (let i = 0; i < count; i++) {
    items.push(decodeMsgpackItem(reader, limits, depth + 1));
  }
  return { kind: 'array', items, byteOffset: start, byteLength: reader.position - start };
}

function decodeMsgpackMap(
  reader: BinaryStreamReader,
  count: number,
  limits: UbdeSecurityLimits,
  depth: number,
  start: number
): UbdeIrNode {
  if (count > limits.maxCollectionItems) {
    throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', `MessagePack map count (${count}) exceeds maxCollectionItems.`);
  }
  const entries: Array<{ key: string; value: UbdeIrNode }> = [];
  for (let i = 0; i < count; i++) {
    const k = decodeMsgpackItem(reader, limits, depth + 1);
    const v = decodeMsgpackItem(reader, limits, depth + 1);
    entries.push({ key: String(k.value ?? k.hex ?? ''), value: v });
  }
  return { kind: 'map', entries, byteOffset: start, byteLength: reader.position - start };
}

function encodeMsgpackNode(
  writer: BinaryStreamWriter,
  node: UbdeIrNode,
  limits: UbdeSecurityLimits,
  depth: number
): void {
  if (depth > limits.maxNestingDepth) {
    throw new UbdeBoundsError('UBDE_MAX_DEPTH_EXCEEDED', `MessagePack encode nesting exceeded limit (${limits.maxNestingDepth}).`);
  }
  switch (node.kind) {
    case 'null':
      writer.writeUInt8(0xc0);
      return;
    case 'boolean':
      writer.writeUInt8(node.value ? 0xc3 : 0xc2);
      return;
    case 'integer': {
      const n = Math.trunc(Number(node.value ?? 0));
      if (n >= 0) {
        if (n <= 0x7f) writer.writeUInt8(n);
        else if (n <= 0xff) writer.writeUInt8(0xcc).writeUInt8(n);
        else if (n <= 0xffff) writer.writeUInt8(0xcd).writeUInt16(n, 'BE');
        else if (n <= 0xffffffff) writer.writeUInt8(0xce).writeUInt32(n, 'BE');
        else writer.writeUInt8(0xcf).writeBigUInt64(BigInt(n), 'BE');
      } else {
        if (n >= -32) writer.writeUInt8(n & 0xff);
        else if (n >= -128) writer.writeUInt8(0xd0).writeInt8(n);
        else if (n >= -32768) writer.writeUInt8(0xd1).writeInt16(n, 'BE');
        else if (n >= -2147483648) writer.writeUInt8(0xd2).writeInt32(n, 'BE');
        else writer.writeUInt8(0xd3).writeBigInt64(BigInt(n), 'BE');
      }
      return;
    }
    case 'bigint': {
      const b = BigInt(String(node.value ?? '0'));
      if (b >= 0n) writer.writeUInt8(0xcf).writeBigUInt64(b, 'BE');
      else writer.writeUInt8(0xd3).writeBigInt64(b, 'BE');
      return;
    }
    case 'float':
      writer.writeUInt8(0xcb).writeFloat64(Number(node.value ?? 0), 'BE');
      return;
    case 'string':
    case 'oid': {
      const buf = Buffer.from(String(node.value ?? ''), 'utf8');
      if (buf.byteLength <= 31) writer.writeUInt8(0xa0 | buf.byteLength);
      else if (buf.byteLength <= 0xff) writer.writeUInt8(0xd9).writeUInt8(buf.byteLength);
      else if (buf.byteLength <= 0xffff) writer.writeUInt8(0xda).writeUInt16(buf.byteLength, 'BE');
      else writer.writeUInt8(0xdb).writeUInt32(buf.byteLength, 'BE');
      writer.writeBytes(buf);
      return;
    }
    case 'bytes': {
      const buf = Buffer.from(node.hex ?? '', 'hex');
      if (buf.byteLength <= 0xff) writer.writeUInt8(0xc4).writeUInt8(buf.byteLength);
      else if (buf.byteLength <= 0xffff) writer.writeUInt8(0xc5).writeUInt16(buf.byteLength, 'BE');
      else writer.writeUInt8(0xc6).writeUInt32(buf.byteLength, 'BE');
      writer.writeBytes(buf);
      return;
    }
    case 'tagged': {
      encodeMsgpackNode(
        writer,
        {
          kind: 'map',
          entries: [
            { key: '$ubdeTag', value: { kind: 'string', value: String(node.tag ?? '') } },
            { key: 'value', value: node.items?.[0] ?? { kind: 'null', value: null } },
          ],
        },
        limits,
        depth + 1
      );
      return;
    }
    case 'array': {
      const items = node.items ?? [];
      if (items.length > limits.maxCollectionItems) {
        throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', 'MessagePack array exceeds maxCollectionItems.');
      }
      if (items.length <= 15) writer.writeUInt8(0x90 | items.length);
      else if (items.length <= 0xffff) writer.writeUInt8(0xdc).writeUInt16(items.length, 'BE');
      else writer.writeUInt8(0xdd).writeUInt32(items.length, 'BE');
      for (const item of items) encodeMsgpackNode(writer, item, limits, depth + 1);
      return;
    }
    case 'map': {
      const entries = node.entries ?? [];
      if (entries.length > limits.maxCollectionItems) {
        throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', 'MessagePack map exceeds maxCollectionItems.');
      }
      if (entries.length <= 15) writer.writeUInt8(0x80 | entries.length);
      else if (entries.length <= 0xffff) writer.writeUInt8(0xde).writeUInt16(entries.length, 'BE');
      else writer.writeUInt8(0xdf).writeUInt32(entries.length, 'BE');
      for (const entry of entries) {
        encodeMsgpackNode(writer, { kind: 'string', value: entry.key }, limits, depth + 1);
        encodeMsgpackNode(writer, entry.value, limits, depth + 1);
      }
      return;
    }
  }
}

export const msgpackCodec: UbdeCodecPlugin = {
  formatId: 'msgpack',
  name: 'MessagePack',
  spec: 'MessagePack Binary Serialization Specification',
  supportsEncode: true,
  supportsDecode: true,
  supportsStreaming: true,
  builtIn: true,
  detect(buf: Buffer, limits: UbdeSecurityLimits): UbdeRecognitionCandidate | null {
    if (buf.byteLength < 2) return null;
    const first = buf[0]!;
    const isMapOrArray =
      (first >= 0x80 && first <= 0x9f) || first === 0xdc || first === 0xdd || first === 0xde || first === 0xdf;
    if (!isMapOrArray) return null;
    try {
      const reader = new BinaryStreamReader(buf, { limits });
      const node = decodeMsgpackItem(reader, limits, 0);
      if (reader.remaining === 0 && (node.kind === 'map' || node.kind === 'array')) {
        return {
          format: 'msgpack',
          confidence: 0.84,
          reason: `Valid MessagePack ${node.kind} consuming all ${buf.byteLength} bytes.`,
        };
      }
    } catch {
      return null;
    }
    return null;
  },
  decode(buf: Buffer, _options, limits) {
    const reader = new BinaryStreamReader(buf, { limits });
    const root = decodeMsgpackItem(reader, limits, 0);
    const warnings: string[] = [];
    if (reader.remaining > 0) {
      warnings.push(`MessagePack payload had ${reader.remaining} trailing byte(s).`);
    }
    return { root, plainValue: irNodeToPlain(root), lossless: warnings.length === 0, warnings };
  },
  encode(input, _options, limits) {
    const writer = new BinaryStreamWriter({ endianness: 'BE', limits });
    encodeMsgpackNode(writer, resolveRootNode(input, limits), limits, 0);
    return { buffer: writer.toBuffer(), warnings: [] };
  },
};

// ============================================================================
// 3. PROTOCOL BUFFERS WIRE CODEC (Schema-aware + Schemaless)
// ============================================================================

function looksLikePrintableUtf8(buf: Buffer): boolean {
  if (buf.byteLength === 0) return true;
  const decoded = buf.toString('utf8');
  if (decoded.includes('\ufffd')) return false;
  for (let i = 0; i < decoded.length; i++) {
    const code = decoded.charCodeAt(i);
    if (code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) return false;
  }
  return true;
}

function decodeProtobufMessage(
  buf: Buffer,
  schema: UbdeBinarySchema | undefined,
  limits: UbdeSecurityLimits,
  depth: number
): { node: UbdeIrNode; warnings: string[] } {
  if (depth > limits.maxNestingDepth) {
    throw new UbdeBoundsError('UBDE_MAX_DEPTH_EXCEEDED', `Protobuf nesting exceeded limit (${limits.maxNestingDepth}).`);
  }
  const reader = new BinaryStreamReader(buf, { endianness: 'LE', limits });
  const fieldById = new Map<number, UbdeSchemaField>();
  if (schema) {
    for (const f of schema.fields) {
      if (typeof f.fieldId === 'number') fieldById.set(f.fieldId, f);
    }
  }

  const entries: Array<{ key: string; fieldId?: number; value: UbdeIrNode; semanticType?: string }> = [];
  const warnings: string[] = [];

  while (!reader.eof) {
    if (entries.length >= limits.maxCollectionItems) {
      throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', `Protobuf field count exceeded limit (${limits.maxCollectionItems}).`);
    }
    const start = reader.position;
    const tag = reader.readVarintBigInt();
    const wireType = Number(tag & 0x7n);
    const fieldNumber = Number(tag >> 3n);
    if (fieldNumber <= 0 || fieldNumber > 536_870_911) {
      throw new UbdeBoundsError('UBDE_PROTOBUF_INVALID_FIELD', `Invalid Protobuf field number: ${fieldNumber}.`);
    }

    const schemaField = fieldById.get(fieldNumber);
    const key = schemaField?.name ?? `field_${fieldNumber}`;

    let valueNode: UbdeIrNode;
    switch (wireType) {
      case 0: {
        const raw = reader.readVarintBigInt();
        if (schemaField?.type === 'bool') {
          valueNode = { kind: 'boolean', value: raw !== 0n, fieldId: fieldNumber };
        } else if (schemaField?.type === 'sint') {
          const zz = (raw >> 1n) ^ -(raw & 1n);
          valueNode =
            zz >= BigInt(Number.MIN_SAFE_INTEGER) && zz <= BigInt(Number.MAX_SAFE_INTEGER)
              ? { kind: 'integer', value: Number(zz), fieldId: fieldNumber }
              : { kind: 'bigint', value: zz.toString(), fieldId: fieldNumber };
        } else if (raw <= BigInt(Number.MAX_SAFE_INTEGER)) {
          valueNode = { kind: 'integer', value: Number(raw), fieldId: fieldNumber };
        } else {
          valueNode = { kind: 'bigint', value: raw.toString(), hex: raw.toString(16), fieldId: fieldNumber };
        }
        break;
      }
      case 1: {
        if (schemaField?.type === 'float64') {
          valueNode = { kind: 'float', value: reader.readFloat64('LE'), fieldId: fieldNumber };
        } else {
          const v = reader.readBigUInt64('LE');
          valueNode =
            v <= BigInt(Number.MAX_SAFE_INTEGER)
              ? { kind: 'integer', value: Number(v), fieldId: fieldNumber }
              : { kind: 'bigint', value: v.toString(), hex: v.toString(16), fieldId: fieldNumber };
        }
        break;
      }
      case 2: {
        const len = reader.readVarintSafeNumber();
        const bytes = reader.readBytes(len);
        if (schemaField?.type === 'string') {
          valueNode = { kind: 'string', value: bytes.toString('utf8'), fieldId: fieldNumber };
        } else if (schemaField?.type === 'bytes') {
          valueNode = { kind: 'bytes', hex: bytes.toString('hex'), fieldId: fieldNumber };
        } else if (schemaField?.type === 'message') {
          const nested = decodeProtobufMessage(bytes, undefined, limits, depth + 1);
          warnings.push(...nested.warnings);
          valueNode = { ...nested.node, fieldId: fieldNumber };
        } else if (looksLikePrintableUtf8(bytes)) {
          valueNode = { kind: 'string', value: bytes.toString('utf8'), fieldId: fieldNumber };
        } else {
          valueNode = { kind: 'bytes', hex: bytes.toString('hex'), fieldId: fieldNumber };
        }
        break;
      }
      case 5: {
        if (schemaField?.type === 'float32') {
          valueNode = { kind: 'float', value: reader.readFloat32('LE'), fieldId: fieldNumber };
        } else {
          valueNode = { kind: 'integer', value: reader.readUInt32('LE'), fieldId: fieldNumber };
        }
        break;
      }
      default:
        throw new UbdeBoundsError('UBDE_PROTOBUF_INVALID_WIRE_TYPE', `Unsupported Protobuf wire type: ${wireType}.`);
    }

    valueNode.byteOffset = start;
    valueNode.byteLength = reader.position - start;
    entries.push({ key, fieldId: fieldNumber, value: valueNode, semanticType: schemaField?.semanticUnit });
  }

  return {
    node: { kind: 'map', entries, byteOffset: 0, byteLength: buf.byteLength },
    warnings,
  };
}

function encodeProtobufMessage(
  node: UbdeIrNode,
  schema: UbdeBinarySchema | undefined,
  limits: UbdeSecurityLimits,
  depth: number
): { buffer: Buffer; warnings: string[] } {
  if (depth > limits.maxNestingDepth) {
    throw new UbdeBoundsError('UBDE_MAX_DEPTH_EXCEEDED', `Protobuf encode nesting exceeded limit (${limits.maxNestingDepth}).`);
  }
  if (node.kind !== 'map') {
    throw new UbdeBoundsError('UBDE_PROTOBUF_REQUIRES_MAP', 'Protobuf wire encoding requires a map/object root.');
  }
  const writer = new BinaryStreamWriter({ endianness: 'LE', limits });
  const warnings: string[] = [];
  const fieldByName = new Map<string, UbdeSchemaField>();
  if (schema) {
    for (const f of schema.fields) fieldByName.set(f.name, f);
  }

  const entries = node.entries ?? [];
  let nextSyntheticFieldId = 1;
  const usedIds = new Set<number>();

  for (const entry of entries) {
    const sf = fieldByName.get(entry.key);
    let fieldId = sf?.fieldId ?? entry.fieldId;
    if (!fieldId) {
      const m = /^field_(\d+)$/.exec(entry.key);
      if (m) fieldId = Number(m[1]);
    }
    if (!fieldId) {
      while (usedIds.has(nextSyntheticFieldId)) nextSyntheticFieldId++;
      fieldId = nextSyntheticFieldId++;
      warnings.push(`Assigned synthetic Protobuf field number ${fieldId} to unmapped key "${entry.key}".`);
    }
    usedIds.add(fieldId);

    const val = entry.value;
    if (val.kind === 'null') continue;

    if (sf?.type === 'sint') {
      writer.writeVarint((fieldId << 3) | 0);
      writer.writeZigZag(BigInt(Math.trunc(Number(val.value ?? 0))));
    } else if (sf?.type === 'float32') {
      writer.writeVarint((fieldId << 3) | 5).writeFloat32(Number(val.value ?? 0), 'LE');
    } else if (sf?.type === 'float64' || val.kind === 'float') {
      writer.writeVarint((fieldId << 3) | 1).writeFloat64(Number(val.value ?? 0), 'LE');
    } else if (val.kind === 'boolean') {
      writer.writeVarint((fieldId << 3) | 0).writeVarint(val.value ? 1 : 0);
    } else if (val.kind === 'integer' || val.kind === 'bigint') {
      const b = BigInt(val.kind === 'bigint' ? String(val.value ?? '0') : Math.trunc(Number(val.value ?? 0)));
      writer.writeVarint((fieldId << 3) | 0);
      if (b < 0n) {
        // Two's complement 64-bit unsigned representation per Protobuf varint spec
        writer.writeVarint(BigInt.asUintN(64, b));
      } else {
        writer.writeVarint(b);
      }
    } else if (val.kind === 'string' || val.kind === 'oid') {
      const bytes = Buffer.from(String(val.value ?? ''), 'utf8');
      writer.writeVarint((fieldId << 3) | 2).writeVarint(bytes.byteLength).writeBytes(bytes);
    } else if (val.kind === 'bytes') {
      const bytes = Buffer.from(val.hex ?? '', 'hex');
      writer.writeVarint((fieldId << 3) | 2).writeVarint(bytes.byteLength).writeBytes(bytes);
    } else if (val.kind === 'map') {
      const nested = encodeProtobufMessage(val, undefined, limits, depth + 1);
      warnings.push(...nested.warnings);
      writer.writeVarint((fieldId << 3) | 2).writeVarint(nested.buffer.byteLength).writeBytes(nested.buffer);
    } else if (val.kind === 'array') {
      for (const item of val.items ?? []) {
        const sub = encodeProtobufMessage(
          { kind: 'map', entries: [{ key: entry.key, fieldId, value: item }] },
          schema,
          limits,
          depth + 1
        );
        warnings.push(...sub.warnings);
        writer.writeBytes(sub.buffer);
      }
    }
  }

  return { buffer: writer.toBuffer(), warnings };
}

export const protobufCodec: UbdeCodecPlugin = {
  formatId: 'protobuf',
  name: 'Protocol Buffers (Wire Format)',
  spec: 'Protobuf Wire Format v3 (schema-aware + schemaless)',
  supportsEncode: true,
  supportsDecode: true,
  supportsStreaming: true,
  builtIn: true,
  detect(buf: Buffer, limits: UbdeSecurityLimits): UbdeRecognitionCandidate | null {
    if (buf.byteLength < 2) return null;
    try {
      const res = decodeProtobufMessage(buf, undefined, limits, 0);
      const count = res.node.entries?.length ?? 0;
      if (count >= 1 && res.node.entries!.every((e) => (e.fieldId ?? 0) >= 1 && (e.fieldId ?? 0) <= 64)) {
        return {
          format: 'protobuf',
          confidence: 0.62,
          reason: `Valid Protobuf wire stream with ${count} low-numbered field(s).`,
        };
      }
    } catch {
      return null;
    }
    return null;
  },
  decode(buf, options, limits) {
    const res = decodeProtobufMessage(buf, options.schema, limits, 0);
    return {
      root: res.node,
      plainValue: irNodeToPlain(res.node),
      lossless: res.warnings.length === 0,
      warnings: res.warnings,
    };
  },
  encode(input, options, limits) {
    const root = resolveRootNode(input, limits);
    return encodeProtobufMessage(root, options.schema, limits, 0);
  },
};

// ============================================================================
// 4. TLV & BER-TLV CODEC
// ============================================================================

function decodeBerTlv(buf: Buffer, limits: UbdeSecurityLimits, depth: number): UbdeIrNode {
  if (depth > limits.maxNestingDepth) {
    throw new UbdeBoundsError('UBDE_MAX_DEPTH_EXCEEDED', `BER-TLV nesting exceeded limit (${limits.maxNestingDepth}).`);
  }
  const reader = new BinaryStreamReader(buf, { endianness: 'BE', limits });
  const entries: Array<{ key: string; fieldId?: number; value: UbdeIrNode }> = [];

  while (!reader.eof) {
    if (entries.length >= limits.maxCollectionItems) {
      throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', 'BER-TLV entry count exceeded maxCollectionItems.');
    }
    const start = reader.position;
    const firstTag = reader.readUInt8();
    const isConstructed = (firstTag & 0x20) !== 0;
    const tagBytes: number[] = [firstTag];
    if ((firstTag & 0x1f) === 0x1f) {
      let next: number;
      let count = 0;
      do {
        if (++count > 4) throw new UbdeBoundsError('UBDE_TLV_INVALID_TAG', 'BER-TLV multi-byte tag exceeds 4 bytes.');
        next = reader.readUInt8();
        tagBytes.push(next);
      } while ((next & 0x80) !== 0);
    }
    const tagHex = Buffer.from(tagBytes).toString('hex').toUpperCase();
    const lenByte = reader.readUInt8();
    let length = 0;
    if ((lenByte & 0x80) === 0) {
      length = lenByte;
    } else {
      const octets = lenByte & 0x7f;
      if (octets === 0 || octets > 4) {
        throw new UbdeBoundsError('UBDE_TLV_INVALID_LENGTH', `Unsupported BER-TLV length octet count: ${octets}.`);
      }
      for (let i = 0; i < octets; i++) {
        length = (length << 8) | reader.readUInt8();
      }
    }
    const valueBuf = reader.readBytes(length);
    const valNode: UbdeIrNode = isConstructed
      ? decodeBerTlv(valueBuf, limits, depth + 1)
      : looksLikePrintableUtf8(valueBuf)
        ? { kind: 'string', value: valueBuf.toString('utf8'), byteOffset: start, byteLength: reader.position - start }
        : { kind: 'bytes', hex: valueBuf.toString('hex'), byteOffset: start, byteLength: reader.position - start };

    entries.push({ key: `tag_0x${tagHex}`, fieldId: parseInt(tagHex, 16), value: valNode });
  }
  return { kind: 'map', entries, byteOffset: 0, byteLength: buf.byteLength };
}

function encodeBerLength(writer: BinaryStreamWriter, len: number): void {
  if (len < 0x80) {
    writer.writeUInt8(len);
  } else if (len <= 0xff) {
    writer.writeUInt8(0x81).writeUInt8(len);
  } else if (len <= 0xffff) {
    writer.writeUInt8(0x82).writeUInt16(len, 'BE');
  } else {
    writer.writeUInt8(0x84).writeUInt32(len, 'BE');
  }
}

export const tlvCodec: UbdeCodecPlugin = {
  formatId: 'tlv',
  name: 'TLV / BER-TLV',
  spec: 'Generic Type-Length-Value & EMV/ISO 7816 BER-TLV',
  supportsEncode: true,
  supportsDecode: true,
  supportsStreaming: true,
  builtIn: true,
  decode(buf, options, limits) {
    if (options.tlvBerMode) {
      const root = decodeBerTlv(buf, limits, 0);
      return { root, plainValue: irNodeToPlain(root), lossless: true, warnings: [], protocolHint: 'ber-tlv' };
    }
    const tagBytes = options.tlvTagBytes ?? 1;
    const lenBytes = options.tlvLengthBytes ?? 2;
    const endian: Endianness = options.endianness ?? 'BE';
    const reader = new BinaryStreamReader(buf, { endianness: endian, limits });
    const entries: Array<{ key: string; fieldId?: number; value: UbdeIrNode }> = [];

    while (!reader.eof) {
      if (entries.length >= limits.maxCollectionItems) {
        throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', 'TLV record count exceeded maxCollectionItems.');
      }
      const start = reader.position;
      const tag = tagBytes === 1 ? reader.readUInt8() : reader.readUInt16(endian);
      const length =
        lenBytes === 1 ? reader.readUInt8() : lenBytes === 2 ? reader.readUInt16(endian) : reader.readUInt32(endian);
      const valBuf = reader.readBytes(length);
      const valueNode: UbdeIrNode = looksLikePrintableUtf8(valBuf)
        ? { kind: 'string', value: valBuf.toString('utf8'), fieldId: tag, byteOffset: start, byteLength: reader.position - start }
        : { kind: 'bytes', hex: valBuf.toString('hex'), fieldId: tag, byteOffset: start, byteLength: reader.position - start };
      entries.push({ key: `tag_${tag}`, fieldId: tag, value: valueNode });
    }
    const root: UbdeIrNode = { kind: 'map', entries, byteOffset: 0, byteLength: buf.byteLength };
    return { root, plainValue: irNodeToPlain(root), lossless: true, warnings: [] };
  },
  encode(input, options, limits) {
    const root = resolveRootNode(input, limits);
    const endian: Endianness = options.endianness ?? 'BE';
    const writer = new BinaryStreamWriter({ endianness: endian, limits });
    const warnings: string[] = [];
    const entries =
      root.kind === 'map'
        ? root.entries ?? []
        : [{ key: 'tag_1', fieldId: 1, value: root }];

    if (options.tlvBerMode) {
      let autoTag = 0x80;
      for (const entry of entries) {
        const tagMatch = /^tag_0x([0-9a-f]+)$/i.exec(entry.key);
        const tagBuf = tagMatch
          ? Buffer.from(tagMatch[1]!.length % 2 === 0 ? tagMatch[1]! : `0${tagMatch[1]!}`, 'hex')
          : Buffer.from([entry.fieldId && entry.fieldId <= 0xff ? entry.fieldId : autoTag++]);
        const valBytes =
          entry.value.kind === 'bytes'
            ? Buffer.from(entry.value.hex ?? '', 'hex')
            : Buffer.from(
                entry.value.kind === 'string'
                  ? String(entry.value.value ?? '')
                  : JSON.stringify(irNodeToPlain(entry.value)),
                'utf8'
              );
        writer.writeBytes(tagBuf);
        encodeBerLength(writer, valBytes.byteLength);
        writer.writeBytes(valBytes);
      }
      return { buffer: writer.toBuffer(), warnings };
    }

    const tagBytes = options.tlvTagBytes ?? 1;
    const lenBytes = options.tlvLengthBytes ?? 2;
    let nextTag = 1;

    for (const entry of entries) {
      let tag = entry.fieldId;
      if (tag === undefined) {
        const m = /^tag_(\d+)$/.exec(entry.key);
        if (m) tag = Number(m[1]);
      }
      if (tag === undefined) {
        tag = nextTag++;
        warnings.push(`Mapped key "${entry.key}" to sequential TLV tag ${tag}.`);
      }
      const valBytes =
        entry.value.kind === 'bytes'
          ? Buffer.from(entry.value.hex ?? '', 'hex')
          : Buffer.from(
              entry.value.kind === 'string'
                ? String(entry.value.value ?? '')
                : String(entry.value.value ?? JSON.stringify(irNodeToPlain(entry.value))),
              'utf8'
            );
      if (tagBytes === 1) writer.writeUInt8(tag & 0xff);
      else writer.writeUInt16(tag & 0xffff, endian);

      if (lenBytes === 1) writer.writeUInt8(valBytes.byteLength);
      else if (lenBytes === 2) writer.writeUInt16(valBytes.byteLength, endian);
      else writer.writeUInt32(valBytes.byteLength, endian);

      writer.writeBytes(valBytes);
    }

    return { buffer: writer.toBuffer(), warnings };
  },
};

// ============================================================================
// 5. ASN.1 BER / DER CODEC (ITU-T X.690)
// ============================================================================

function decodeOidBytes(buf: Buffer): string {
  if (buf.byteLength === 0) throw new UbdeBoundsError('UBDE_ASN1_INVALID_OID', 'Empty ASN.1 OID.');
  const first = buf[0]!;
  const arcs: number[] = [Math.min(2, Math.floor(first / 40)), first < 80 ? first % 40 : first - 80];
  let acc = 0n;
  let inArc = false;
  for (let i = 1; i < buf.byteLength; i++) {
    const b = buf[i]!;
    acc = (acc << 7n) | BigInt(b & 0x7f);
    inArc = true;
    if ((b & 0x80) === 0) {
      arcs.push(Number(acc));
      acc = 0n;
      inArc = false;
    }
  }
  if (inArc) throw new UbdeBoundsError('UBDE_ASN1_INVALID_OID', 'Truncated ASN.1 OID subidentifier.');
  return arcs.join('.');
}

function encodeOidBytes(oid: string): Buffer {
  const parts = oid.split('.').map((p) => Number(p));
  if (parts.length < 2 || parts.some((n) => !Number.isInteger(n) || n < 0)) {
    throw new UbdeBoundsError('UBDE_ASN1_INVALID_OID', `Invalid OID string: "${oid}".`);
  }
  const out: number[] = [parts[0]! * 40 + parts[1]!];
  for (let i = 2; i < parts.length; i++) {
    let v = BigInt(parts[i]!);
    if (v === 0n) {
      out.push(0);
      continue;
    }
    const octets: number[] = [];
    while (v > 0n) {
      octets.unshift(Number(v & 0x7fn));
      v >>= 7n;
    }
    for (let j = 0; j < octets.length - 1; j++) {
      octets[j] = octets[j]! | 0x80;
    }
    out.push(...octets);
  }
  return Buffer.from(out);
}

function decodeAsn1Integer(buf: Buffer): bigint {
  if (buf.byteLength === 0) throw new UbdeBoundsError('UBDE_ASN1_INVALID_INT', 'Empty ASN.1 INTEGER.');
  let val = (buf[0]! & 0x80) !== 0 ? -1n : 0n;
  for (let i = 0; i < buf.byteLength; i++) {
    val = (val << 8n) | BigInt(buf[i]!);
  }
  return val;
}

function encodeAsn1Integer(value: bigint): Buffer {
  if (value === 0n) return Buffer.from([0x00]);
  const bytes: number[] = [];
  let v = value;
  const negative = v < 0n;
  while (true) {
    bytes.unshift(Number(v & 0xffn));
    v >>= 8n;
    if (!negative && v === 0n) {
      if ((bytes[0]! & 0x80) !== 0) bytes.unshift(0x00);
      break;
    }
    if (negative && v === -1n) {
      if ((bytes[0]! & 0x80) === 0) bytes.unshift(0xff);
      break;
    }
  }
  return Buffer.from(bytes);
}

function decodeAsn1Node(reader: BinaryStreamReader, limits: UbdeSecurityLimits, depth: number): UbdeIrNode {
  if (depth > limits.maxNestingDepth) {
    throw new UbdeBoundsError('UBDE_MAX_DEPTH_EXCEEDED', `ASN.1 nesting exceeded limit (${limits.maxNestingDepth}).`);
  }
  const start = reader.position;
  const tag = reader.readUInt8();
  const lenFirst = reader.readUInt8();
  let length = 0;
  if ((lenFirst & 0x80) === 0) {
    length = lenFirst;
  } else {
    const octets = lenFirst & 0x7f;
    if (octets === 0 || octets > 4) {
      throw new UbdeBoundsError('UBDE_ASN1_INVALID_LENGTH', `Unsupported ASN.1 length encoding (octets=${octets}).`);
    }
    for (let i = 0; i < octets; i++) {
      length = (length << 8) | reader.readUInt8();
    }
  }
  const content = reader.readBytes(length);
  const byteLength = reader.position - start;

  switch (tag) {
    case 0x01: // BOOLEAN
      if (content.byteLength !== 1) throw new UbdeBoundsError('UBDE_ASN1_MALFORMED', 'ASN.1 BOOLEAN must be 1 byte.');
      return { kind: 'boolean', value: content[0]! !== 0, byteOffset: start, byteLength };
    case 0x02: {
      // INTEGER
      const v = decodeAsn1Integer(content);
      return v >= BigInt(Number.MIN_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER)
        ? { kind: 'integer', value: Number(v), byteOffset: start, byteLength }
        : { kind: 'bigint', value: v.toString(), byteOffset: start, byteLength };
    }
    case 0x03: // BIT STRING
      return { kind: 'bytes', hex: content.toString('hex'), semanticType: 'asn1_bit_string', byteOffset: start, byteLength };
    case 0x04: // OCTET STRING
      return { kind: 'bytes', hex: content.toString('hex'), semanticType: 'asn1_octet_string', byteOffset: start, byteLength };
    case 0x05: // NULL
      return { kind: 'null', value: null, byteOffset: start, byteLength };
    case 0x06: // OBJECT IDENTIFIER
      return { kind: 'oid', value: decodeOidBytes(content), byteOffset: start, byteLength };
    case 0x0c: // UTF8String
    case 0x12: // NumericString
    case 0x13: // PrintableString
    case 0x16: // IA5String
      return { kind: 'string', value: content.toString('utf8'), semanticType: `asn1_str_0x${tag.toString(16)}`, byteOffset: start, byteLength };
    case 0x30: // SEQUENCE
    case 0x31: {
      // SET
      const subReader = new BinaryStreamReader(content, { limits });
      const items: UbdeIrNode[] = [];
      while (!subReader.eof) {
        if (items.length >= limits.maxCollectionItems) {
          throw new UbdeBoundsError('UBDE_COLLECTION_TOO_LARGE', 'ASN.1 SEQUENCE/SET exceeded maxCollectionItems.');
        }
        items.push(decodeAsn1Node(subReader, limits, depth + 1));
      }
      return {
        kind: 'array',
        items,
        semanticType: tag === 0x30 ? 'asn1_sequence' : 'asn1_set',
        byteOffset: start,
        byteLength,
      };
    }
    default: {
      const isConstructed = (tag & 0x20) !== 0;
      if (isConstructed) {
        const subReader = new BinaryStreamReader(content, { limits });
        const items: UbdeIrNode[] = [];
        while (!subReader.eof) {
          items.push(decodeAsn1Node(subReader, limits, depth + 1));
        }
        return { kind: 'tagged', tag, items, byteOffset: start, byteLength };
      }
      return {
        kind: 'tagged',
        tag,
        items: [{ kind: 'bytes', hex: content.toString('hex') }],
        byteOffset: start,
        byteLength,
      };
    }
  }
}

function encodeAsn1Node(node: UbdeIrNode, limits: UbdeSecurityLimits, depth: number): Buffer {
  if (depth > limits.maxNestingDepth) {
    throw new UbdeBoundsError('UBDE_MAX_DEPTH_EXCEEDED', `ASN.1 encode nesting exceeded limit (${limits.maxNestingDepth}).`);
  }
  const wrap = (tag: number, content: Buffer): Buffer => {
    const w = new BinaryStreamWriter({ endianness: 'BE', limits });
    w.writeUInt8(tag);
    encodeBerLength(w, content.byteLength);
    w.writeBytes(content);
    return w.toBuffer();
  };

  switch (node.kind) {
    case 'null':
      return Buffer.from([0x05, 0x00]);
    case 'boolean':
      return Buffer.from([0x01, 0x01, node.value ? 0xff : 0x00]);
    case 'integer':
      return wrap(0x02, encodeAsn1Integer(BigInt(Math.trunc(Number(node.value ?? 0)))));
    case 'bigint':
      return wrap(0x02, encodeAsn1Integer(BigInt(String(node.value ?? '0'))));
    case 'float':
      return wrap(0x0c, Buffer.from(String(node.value ?? 0), 'utf8'));
    case 'oid':
      return wrap(0x06, encodeOidBytes(String(node.value ?? '1.2')));
    case 'string':
      return wrap(0x0c, Buffer.from(String(node.value ?? ''), 'utf8'));
    case 'bytes':
      return wrap(0x04, Buffer.from(node.hex ?? '', 'hex'));
    case 'array': {
      const parts = (node.items ?? []).map((item) => encodeAsn1Node(item, limits, depth + 1));
      return wrap(0x30, Buffer.concat(parts));
    }
    case 'map': {
      // Encode map as SEQUENCE of key/value SEQUENCE pairs for deterministic DER interoperability
      const pairs = (node.entries ?? []).map((entry) =>
        wrap(
          0x30,
          Buffer.concat([
            wrap(0x0c, Buffer.from(entry.key, 'utf8')),
            encodeAsn1Node(entry.value, limits, depth + 1),
          ])
        )
      );
      return wrap(0x30, Buffer.concat(pairs));
    }
    case 'tagged': {
      const tagNum = typeof node.tag === 'number' ? node.tag & 0xff : 0xa0;
      const inner = node.items?.[0] ? encodeAsn1Node(node.items[0], limits, depth + 1) : Buffer.alloc(0);
      return wrap(tagNum, inner);
    }
  }
}

export const asn1DerCodec: UbdeCodecPlugin = {
  formatId: 'asn1_der',
  name: 'ASN.1 BER / DER (ITU-T X.690)',
  spec: 'ITU-T X.690 Basic / Distinguished Encoding Rules',
  supportsEncode: true,
  supportsDecode: true,
  supportsStreaming: true,
  builtIn: true,
  detect(buf: Buffer, limits: UbdeSecurityLimits): UbdeRecognitionCandidate | null {
    if (buf.byteLength < 2 || (buf[0]! !== 0x30 && buf[0]! !== 0x31)) return null;
    try {
      const reader = new BinaryStreamReader(buf, { limits });
      decodeAsn1Node(reader, limits, 0);
      if (reader.remaining === 0) {
        return {
          format: 'asn1_der',
          confidence: 0.91,
          reason: `Valid ASN.1 DER/BER SEQUENCE/SET spanning all ${buf.byteLength} bytes.`,
        };
      }
    } catch {
      return null;
    }
    return null;
  },
  decode(buf, _options, limits) {
    const reader = new BinaryStreamReader(buf, { limits });
    const root = decodeAsn1Node(reader, limits, 0);
    const warnings: string[] = [];
    if (reader.remaining > 0) {
      warnings.push(`ASN.1 payload had ${reader.remaining} trailing byte(s).`);
    }
    return { root, plainValue: irNodeToPlain(root), lossless: warnings.length === 0, warnings };
  },
  encode(input, _options, limits) {
    const root = resolveRootNode(input, limits);
    const warnings: string[] = [];
    if (root.kind === 'map') {
      warnings.push('Encoded object map as ASN.1 DER SEQUENCE of [UTF8String key, value] pairs.');
    }
    return { buffer: encodeAsn1Node(root, limits, 0), warnings };
  },
};

// ============================================================================
// 6. JSON <-> BINARY CODEC
// ============================================================================

export const jsonCodec: UbdeCodecPlugin = {
  formatId: 'json',
  name: 'UTF-8 JSON',
  spec: 'RFC 8259 UTF-8 JSON <-> Normalized Binary IR',
  supportsEncode: true,
  supportsDecode: true,
  supportsStreaming: true,
  builtIn: true,
  detect(buf: Buffer): UbdeRecognitionCandidate | null {
    if (buf.byteLength < 2) return null;
    const trimmed = buf.toString('utf8').trim();
    if (!(trimmed.startsWith('{') && trimmed.endsWith('}')) && !(trimmed.startsWith('[') && trimmed.endsWith(']'))) {
      return null;
    }
    try {
      JSON.parse(trimmed);
      return { format: 'json', confidence: 0.95, reason: 'Valid UTF-8 JSON object or array.' };
    } catch {
      return null;
    }
  },
  decode(buf, _options, limits) {
    if (buf.byteLength > limits.maxInputBytes) {
      throw new UbdeBoundsError('UBDE_INPUT_TOO_LARGE', 'JSON input exceeds maxInputBytes.');
    }
    const parsed: unknown = JSON.parse(buf.toString('utf8'));
    const root = plainToIrNode(parsed, limits);
    return { root, plainValue: parsed, lossless: true, warnings: [] };
  },
  encode(input, options, limits) {
    const root = resolveRootNode(input, limits);
    const plain = irNodeToPlain(root);
    const text = options.canonical ? JSON.stringify(plain) : JSON.stringify(plain, null, 2);
    const buf = Buffer.from(text, 'utf8');
    if (buf.byteLength > limits.maxOutputBytes) {
      throw new UbdeBoundsError('UBDE_OUTPUT_TOO_LARGE', 'Encoded JSON exceeds maxOutputBytes.');
    }
    return { buffer: buf, warnings: [] };
  },
};

// ============================================================================
// 7. NETWORK PACKET CODEC (IPv4 + RFC 1071 Checksum + UDP / TCP)
// ============================================================================

const IPV4_BIT_FIELDS = [
  { name: 'version', bitOffset: 0, bitLength: 4 },
  { name: 'ihl', bitOffset: 4, bitLength: 4 },
  { name: 'dscp', bitOffset: 8, bitLength: 6 },
  { name: 'ecn', bitOffset: 14, bitLength: 2 },
  { name: 'flags', bitOffset: 48, bitLength: 3 },
  { name: 'fragmentOffset', bitOffset: 51, bitLength: 13 },
];

function formatIpv4(buf: Buffer, offset: number): string {
  return `${buf[offset]!}.${buf[offset + 1]!}.${buf[offset + 2]!}.${buf[offset + 3]!}`;
}

function parseIpv4(ip: string): [number, number, number, number] {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    throw new UbdeBoundsError('UBDE_INVALID_IPV4', `Invalid IPv4 address: "${ip}".`);
  }
  return [parts[0]!, parts[1]!, parts[2]!, parts[3]!];
}

export const networkPacketCodec: UbdeCodecPlugin = {
  formatId: 'network_packet',
  name: 'IPv4 / UDP / TCP Packet Frame',
  spec: 'RFC 791 IPv4 + RFC 768 UDP / RFC 793 TCP + RFC 1071 Header Checksum',
  supportsEncode: true,
  supportsDecode: true,
  supportsStreaming: false,
  builtIn: true,
  detect(buf: Buffer): UbdeRecognitionCandidate | null {
    if (buf.byteLength < 20) return null;
    const version = buf[0]! >>> 4;
    const ihl = buf[0]! & 0x0f;
    if (version !== 4 || ihl < 5) return null;
    const headerLen = ihl * 4;
    const totalLen = buf.readUInt16BE(2);
    if (buf.byteLength < headerLen || totalLen < headerLen || totalLen > buf.byteLength) return null;
    const checksum = ChecksumValidator.ipv4HeaderChecksum(buf.subarray(0, headerLen));
    if (checksum === 0) {
      return {
        format: 'network_packet',
        confidence: 0.96,
        reason: `Valid IPv4 header (IHL=${ihl}, totalLength=${totalLen}, RFC 1071 checksum verified).`,
        protocolHint: buf[9] === 17 ? 'ipv4/udp' : buf[9] === 6 ? 'ipv4/tcp' : `ipv4/proto-${buf[9]}`,
      };
    }
    return null;
  },
  decode(buf, _options, limits) {
    if (buf.byteLength < 20) {
      throw new UbdeBoundsError('UBDE_TRUNCATED_INPUT', 'IPv4 packet must be at least 20 bytes.');
    }
    const bits = BitFieldProcessor.extractFields(buf.subarray(0, 8), IPV4_BIT_FIELDS);
    if (bits.version !== 4 || bits.ihl! < 5) {
      throw new UbdeBoundsError('UBDE_INVALID_IPV4', `Unsupported IP version/IHL: v${bits.version}, ihl=${bits.ihl}.`);
    }
    const headerLen = bits.ihl! * 4;
    if (buf.byteLength < headerLen) {
      throw new UbdeBoundsError('UBDE_TRUNCATED_INPUT', `IPv4 header length (${headerLen}) exceeds packet length (${buf.byteLength}).`);
    }
    const headerBuf = buf.subarray(0, headerLen);
    const totalLength = headerBuf.readUInt16BE(2);
    const identification = headerBuf.readUInt16BE(4);
    const ttl = headerBuf.readUInt8(8);
    const protocol = headerBuf.readUInt8(9);
    const headerChecksum = headerBuf.readUInt16BE(10);
    const headerChecksumValid = ChecksumValidator.ipv4HeaderChecksum(headerBuf) === 0;
    const srcIp = formatIpv4(headerBuf, 12);
    const dstIp = formatIpv4(headerBuf, 16);

    const warnings: string[] = [];
    if (!headerChecksumValid) {
      warnings.push(`IPv4 RFC 1071 header checksum invalid (header value 0x${headerChecksum.toString(16).padStart(4, '0')}).`);
    }

    const body = buf.subarray(headerLen, Math.min(buf.byteLength, totalLength));
    let l4: Record<string, unknown> = { protocolNumber: protocol, payloadHex: body.toString('hex') };
    let protocolHint = `ipv4/proto-${protocol}`;

    if (protocol === 17 && body.byteLength >= 8) {
      protocolHint = 'ipv4/udp';
      const srcPort = body.readUInt16BE(0);
      const dstPort = body.readUInt16BE(2);
      const udpLen = body.readUInt16BE(4);
      const udpChecksum = body.readUInt16BE(6);
      const udpPayload = body.subarray(8, Math.min(body.byteLength, udpLen));
      l4 = {
        transport: 'udp',
        srcPort,
        dstPort,
        length: udpLen,
        checksumHex: udpChecksum.toString(16).padStart(4, '0'),
        payloadHex: udpPayload.toString('hex'),
        payloadUtf8: looksLikePrintableUtf8(udpPayload) ? udpPayload.toString('utf8') : undefined,
      };
    } else if (protocol === 6 && body.byteLength >= 20) {
      protocolHint = 'ipv4/tcp';
      const srcPort = body.readUInt16BE(0);
      const dstPort = body.readUInt16BE(2);
      const seqNum = body.readUInt32BE(4);
      const ackNum = body.readUInt32BE(8);
      const dataOffset = (body.readUInt8(12) >>> 4) * 4;
      const tcpFlags = body.readUInt8(13);
      const windowSize = body.readUInt16BE(14);
      const tcpPayload = dataOffset <= body.byteLength ? body.subarray(dataOffset) : Buffer.alloc(0);
      l4 = {
        transport: 'tcp',
        srcPort,
        dstPort,
        seqNum,
        ackNum,
        dataOffset,
        flags: {
          fin: (tcpFlags & 0x01) !== 0,
          syn: (tcpFlags & 0x02) !== 0,
          rst: (tcpFlags & 0x04) !== 0,
          psh: (tcpFlags & 0x08) !== 0,
          ack: (tcpFlags & 0x10) !== 0,
          urg: (tcpFlags & 0x20) !== 0,
        },
        windowSize,
        payloadHex: tcpPayload.toString('hex'),
      };
    }

    const plain = {
      version: bits.version,
      ihl: bits.ihl,
      dscp: bits.dscp,
      ecn: bits.ecn,
      totalLength,
      identification,
      flags: bits.flags,
      fragmentOffset: bits.fragmentOffset,
      ttl,
      protocol,
      headerChecksumHex: headerChecksum.toString(16).padStart(4, '0'),
      headerChecksumValid,
      srcIp,
      dstIp,
      l4,
    };

    return {
      root: plainToIrNode(plain, limits),
      plainValue: plain,
      lossless: headerChecksumValid,
      warnings,
      protocolHint,
    };
  },
  encode(input, _options, limits) {
    const raw = isIrEnvelope(input) ? (input.plainValue as Record<string, unknown>) : (input as Record<string, unknown>);
    const srcIp = parseIpv4(String(raw?.srcIp ?? '127.0.0.1'));
    const dstIp = parseIpv4(String(raw?.dstIp ?? '127.0.0.1'));
    const ttl = Number(raw?.ttl ?? 64) & 0xff;
    const identification = Number(raw?.identification ?? 0x1234) & 0xffff;
    const l4Obj = (raw?.l4 as Record<string, unknown> | undefined) ?? {};
    const transport = String(l4Obj.transport ?? (raw?.protocol === 6 ? 'tcp' : 'udp')).toLowerCase();
    const protocol = transport === 'tcp' ? 6 : Number(raw?.protocol ?? 17);

    const payloadBuf =
      typeof l4Obj.payloadHex === 'string'
        ? Buffer.from(l4Obj.payloadHex, 'hex')
        : typeof l4Obj.payloadUtf8 === 'string'
          ? Buffer.from(l4Obj.payloadUtf8, 'utf8')
          : Buffer.from(JSON.stringify(raw ?? {}), 'utf8');

    let l4Buf: Buffer;
    if (protocol === 17) {
      const w = new BinaryStreamWriter({ endianness: 'BE', limits });
      w.writeUInt16(Number(l4Obj.srcPort ?? 5000))
        .writeUInt16(Number(l4Obj.dstPort ?? 5001))
        .writeUInt16(8 + payloadBuf.byteLength)
        .writeUInt16(0)
        .writeBytes(payloadBuf);
      l4Buf = w.toBuffer();
    } else if (protocol === 6) {
      const w = new BinaryStreamWriter({ endianness: 'BE', limits });
      const flagsObj = (l4Obj.flags as Record<string, boolean> | undefined) ?? {};
      const flagByte =
        (flagsObj.fin ? 0x01 : 0) |
        (flagsObj.syn ? 0x02 : 0) |
        (flagsObj.rst ? 0x04 : 0) |
        (flagsObj.psh ? 0x08 : 0) |
        (flagsObj.ack ? 0x10 : 0) |
        (flagsObj.urg ? 0x20 : 0);
      w.writeUInt16(Number(l4Obj.srcPort ?? 5000))
        .writeUInt16(Number(l4Obj.dstPort ?? 5001))
        .writeUInt32(Number(l4Obj.seqNum ?? 1))
        .writeUInt32(Number(l4Obj.ackNum ?? 0))
        .writeUInt8(0x50) // data offset = 5 (20 bytes)
        .writeUInt8(flagByte)
        .writeUInt16(Number(l4Obj.windowSize ?? 65535))
        .writeUInt16(0)
        .writeUInt16(0)
        .writeBytes(payloadBuf);
      l4Buf = w.toBuffer();
    } else {
      l4Buf = payloadBuf;
    }

    const totalLen = 20 + l4Buf.byteLength;
    const header = Buffer.alloc(20, 0);
    BitFieldProcessor.writeBits(header, 0, 4, 4); // version = 4
    BitFieldProcessor.writeBits(header, 4, 4, 5); // IHL = 5
    BitFieldProcessor.writeBits(header, 8, 6, Number(raw?.dscp ?? 0));
    BitFieldProcessor.writeBits(header, 14, 2, Number(raw?.ecn ?? 0));
    header.writeUInt16BE(totalLen, 2);
    header.writeUInt16BE(identification, 4);
    BitFieldProcessor.writeBits(header, 48, 3, Number(raw?.flags ?? 2)); // DF by default
    BitFieldProcessor.writeBits(header, 51, 13, Number(raw?.fragmentOffset ?? 0));
    header.writeUInt8(ttl, 8);
    header.writeUInt8(protocol, 9);
    header.writeUInt16BE(0, 10);
    header.set(srcIp, 12);
    header.set(dstIp, 16);
    const csum = ChecksumValidator.ipv4HeaderChecksum(header);
    header.writeUInt16BE(csum, 10);

    return { buffer: Buffer.concat([header, l4Buf]), warnings: [] };
  },
};

// ============================================================================
// 8. INDUSTRIAL MODBUS CODEC (Modbus RTU + Modbus TCP, reusing UPF CRC-16)
// ============================================================================

export const industrialModbusCodec: UbdeCodecPlugin = {
  formatId: 'industrial_modbus',
  name: 'Industrial Modbus RTU / TCP',
  spec: 'Modbus Application Protocol v1.1b3 (RTU CRC-16/MODBUS & TCP MBAP)',
  supportsEncode: true,
  supportsDecode: true,
  supportsStreaming: true,
  builtIn: true,
  detect(buf: Buffer): UbdeRecognitionCandidate | null {
    // Prefer semantically valid Modbus RTU (single or concatenated frames with verified CRC-16/MODBUS,
    // valid slave address 0..247, valid FC, and valid per-FC frame length & register quantity bounds)
    if (buf.byteLength >= 5 && buf.byteLength <= 1024) {
      const rtu = parseModbusRtuFrames(buf);
      if (rtu.allValid && rtu.validFrameCount >= 1) {
        const first = rtu.frames[0]!;
        return {
          format: 'industrial_modbus',
          confidence: rtu.concatenatedFramesDetected ? 0.96 : 0.94,
          reason: rtu.concatenatedFramesDetected
            ? `Valid concatenated Modbus RTU stream (${rtu.validFrameCount} frames, all CRC-16/MODBUS verified).`
            : `Valid Modbus RTU frame (slave=${first.slaveAddress}, FC=0x${first.functionCode.toString(16).padStart(2, '0')} ${first.functionName}, CRC-16=0x${first.crc16ComputedHex}).`,
          protocolHint: 'modbus_rtu',
        };
      }
    }
    // Check Modbus TCP MBAP (protoId === 0, len matches remaining bytes)
    if (buf.byteLength >= 8) {
      const protoId = buf.readUInt16BE(2);
      const mbapLen = buf.readUInt16BE(4);
      const fc = buf[7]!;
      if (protoId === 0 && mbapLen === buf.byteLength - 6 && fc >= 1 && fc <= 127) {
        return {
          format: 'industrial_modbus',
          confidence: 0.9,
          reason: `Valid Modbus TCP MBAP frame (unit=${buf[6]}, fc=0x${fc.toString(16)}).`,
          protocolHint: 'modbus_tcp',
        };
      }
    }
    return null;
  },
  decode(buf, _options, limits) {
    // Prefer verified Modbus RTU when parseModbusRtuFrames confirms valid RTU framing + CRC-16/MODBUS
    const rtuProbe = buf.byteLength >= 4 && buf.byteLength <= 4096 ? parseModbusRtuFrames(buf) : null;
    const isVerifiedRtu = Boolean(rtuProbe && rtuProbe.validFrameCount >= 1 && rtuProbe.frames[0]?.crc16Valid);

    // Check Modbus TCP if NOT a verified RTU frame and MBAP matches cleanly
    if (!isVerifiedRtu && buf.byteLength >= 8 && buf.readUInt16BE(2) === 0 && buf.readUInt16BE(4) === buf.byteLength - 6) {
      const transactionId = buf.readUInt16BE(0);
      const unitId = buf.readUInt8(6);
      const functionCode = buf.readUInt8(7);
      const data = buf.subarray(8);
      const plain = {
        variant: 'modbus_tcp',
        transactionId,
        unitId,
        functionCode,
        isException: (functionCode & 0x80) !== 0,
        dataHex: data.toString('hex'),
        registers:
          data.byteLength >= 2 && data.byteLength % 2 === 0
            ? Array.from({ length: data.byteLength / 2 }, (_, i) => data.readUInt16BE(i * 2))
            : undefined,
      };
      return {
        root: plainToIrNode(plain, limits),
        plainValue: plain,
        lossless: true,
        warnings: [],
        protocolHint: 'modbus_tcp',
      };
    }

    if (buf.byteLength < 4) {
      throw new UbdeBoundsError('UBDE_TRUNCATED_INPUT', 'Modbus RTU frame requires at least 4 bytes.');
    }
    const parsed = rtuProbe ?? parseModbusRtuFrames(buf);
    const first = parsed.frames[0];
    const plain = {
      variant: 'modbus_rtu',
      unitId: first?.slaveAddress ?? buf.readUInt8(0),
      slaveAddress: first?.slaveAddress ?? buf.readUInt8(0),
      addressClass: first?.addressClass ?? 'reserved_invalid',
      functionCode: first?.functionCode ?? buf.readUInt8(1),
      functionName: first?.functionName ?? 'Unknown',
      isException: first?.isException ?? ((buf.readUInt8(1) & 0x80) !== 0),
      directionHint: first?.directionHint ?? 'unknown',
      startAddress: first?.startAddress,
      quantity: first?.quantity,
      byteCount: first?.byteCount,
      registers: first?.registers,
      singleValue: first?.singleValue,
      dataHex: first?.dataHex ?? buf.subarray(2, buf.byteLength - 2).toString('hex'),
      crc16Valid: first?.crc16Valid ?? false,
      crc16ComputedHex: first?.crc16ComputedHex,
      crc16FrameHex: first?.crc16FrameHex,
      semanticValid: parsed.allValid,
      frameCount: parsed.frames.length,
      concatenatedFramesDetected: parsed.concatenatedFramesDetected,
      incompleteTailDetected: parsed.incompleteTailDetected,
      incompleteTailHex: parsed.incompleteTailHex,
      frames: parsed.frames,
    };
    return {
      root: plainToIrNode(plain, limits),
      plainValue: plain,
      lossless: parsed.allValid,
      warnings: parsed.warnings,
      protocolHint: 'modbus_rtu',
    };
  },
  encode(input, _options, limits) {
    const raw = (isIrEnvelope(input) ? input.plainValue : input) as Record<string, unknown>;
    const variant = String(raw?.variant ?? 'modbus_rtu');
    const unitId = Number(raw?.unitId ?? 1) & 0xff;
    const functionCode = Number(raw?.functionCode ?? 3) & 0xff;
    const dataBuf =
      typeof raw?.dataHex === 'string'
        ? Buffer.from(raw.dataHex, 'hex')
        : Array.isArray(raw?.registers)
          ? (() => {
              const w = new BinaryStreamWriter({ endianness: 'BE', limits });
              for (const r of raw.registers as number[]) w.writeUInt16(Number(r) & 0xffff, 'BE');
              return w.toBuffer();
            })()
          : Buffer.from([0x00, 0x00, 0x00, 0x01]);

    if (variant === 'modbus_tcp') {
      const w = new BinaryStreamWriter({ endianness: 'BE', limits });
      w.writeUInt16(Number(raw?.transactionId ?? 1) & 0xffff, 'BE')
        .writeUInt16(0, 'BE')
        .writeUInt16(2 + dataBuf.byteLength, 'BE')
        .writeUInt8(unitId)
        .writeUInt8(functionCode)
        .writeBytes(dataBuf);
      return { buffer: w.toBuffer(), warnings: [] };
    }

    const pdu = Buffer.concat([Buffer.from([unitId, functionCode]), dataBuf]);
    return { buffer: ChecksumValidator.appendChecksum(pdu, 'crc16_modbus', 'LE'), warnings: [] };
  },
};

// ============================================================================
// 9. UDCA CAPABILITY MANIFEST CODEC (JSON or CBOR + Ed25519 verification)
// ============================================================================

export const udcaManifestCodec: UbdeCodecPlugin = {
  formatId: 'udca_manifest',
  name: 'UDCA Capability Manifest',
  spec: 'SoSC UDCA Signed Node Capability Manifest (JSON / CBOR + Ed25519)',
  supportsEncode: true,
  supportsDecode: true,
  supportsStreaming: false,
  builtIn: true,
  detect(buf: Buffer, limits: UbdeSecurityLimits): UbdeRecognitionCandidate | null {
    try {
      let obj: unknown = null;
      const trimmed = buf.toString('utf8').trim();
      if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
        obj = JSON.parse(trimmed);
      } else {
        const cborDecoded = cborCodec.decode(buf, {}, limits);
        obj = cborDecoded.plainValue;
      }
      const rec = obj as Partial<SignedUdcaNodeManifest> | null;
      if (rec?.payload && typeof rec.payload.nodeId === 'string' && typeof rec.signatureBase64 === 'string') {
        return {
          format: 'udca_manifest',
          confidence: 0.99,
          reason: `Detected signed UDCA node capability manifest (${rec.payload.nodeId}).`,
          protocolHint: trimmed.startsWith('{') ? 'udca_manifest_json' : 'udca_manifest_cbor',
        };
      }
    } catch {
      return null;
    }
    return null;
  },
  decode(buf, _options, limits) {
    let manifest: SignedUdcaNodeManifest;
    let encodingUsed: 'json' | 'cbor' = 'json';
    const trimmed = buf.toString('utf8').trim();
    if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      manifest = JSON.parse(trimmed) as SignedUdcaNodeManifest;
      encodingUsed = 'json';
    } else {
      manifest = cborCodec.decode(buf, {}, limits).plainValue as SignedUdcaNodeManifest;
      encodingUsed = 'cbor';
    }

    const verification = verifySignedNodeManifest(manifest);
    const warnings: string[] = [];
    if (!verification.valid) {
      warnings.push(`UDCA manifest signature invalid: ${verification.reason ?? 'unknown error'}`);
    }
    const plain = {
      encodingUsed,
      signatureVerified: verification.valid,
      verificationReason: verification.reason,
      manifest,
    };
    return {
      root: plainToIrNode(plain, limits),
      plainValue: plain,
      lossless: verification.valid,
      warnings,
      protocolHint: `udca_manifest_${encodingUsed}`,
    };
  },
  encode(input, options, limits) {
    const raw = (isIrEnvelope(input) ? input.plainValue : input) as Record<string, unknown>;
    const manifestObj = (raw?.manifest ?? raw) as unknown;
    // Encode as compact CBOR if canonical === true, otherwise UTF-8 JSON
    if (options.canonical) {
      return cborCodec.encode(manifestObj, { ...options, format: 'cbor' }, limits);
    }
    return jsonCodec.encode(manifestObj, { ...options, format: 'json' }, limits);
  },
};

export const BUILT_IN_UBDE_CODECS: readonly UbdeCodecPlugin[] = [
  udcaManifestCodec,
  networkPacketCodec,
  industrialModbusCodec,
  asn1DerCodec,
  jsonCodec,
  cborCodec,
  msgpackCodec,
  protobufCodec,
  tlvCodec,
  ...EXTENDED_UBDE_CODECS,
];
