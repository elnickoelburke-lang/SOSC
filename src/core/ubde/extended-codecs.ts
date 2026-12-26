import { ChecksumValidator } from './integrity.js';
import { EndiannessManager, UbdeBoundsError } from './primitives.js';
import { decomposeIeee754 } from './structural-intelligence.js';
import {
  Endianness,
  UbdeCodecPlugin,
  UbdeIntermediateRepresentation,
  UbdeIrNode,
  UbdeRecognitionCandidate,
  UbdeSecurityLimits,
} from './types.js';

function isIrEnvelope(input: unknown): input is UbdeIntermediateRepresentation {
  return Boolean(
    input &&
      typeof input === 'object' &&
      'irVersion' in input &&
      'root' in input &&
      'provenance' in input
  );
}

function simplePlainToNode(val: unknown): UbdeIrNode {
  if (val === null || val === undefined) return { kind: 'null', value: null };
  if (typeof val === 'boolean') return { kind: 'boolean', value: val };
  if (typeof val === 'number') return { kind: Number.isInteger(val) ? 'integer' : 'float', value: val };
  if (typeof val === 'string') return { kind: 'string', value: val };
  if (Array.isArray(val)) return { kind: 'array', items: val.map((item) => simplePlainToNode(item)) };
  if (typeof val === 'object') {
    return {
      kind: 'map',
      entries: Object.entries(val as Record<string, unknown>)
        .filter(([, v]) => v !== undefined)
        .map(([k, v]) => ({ key: k, value: simplePlainToNode(v) })),
    };
  }
  return { kind: 'string', value: String(val) };
}

// ============================================================================
// FULL MODBUS RTU SEMANTIC & MULTI-FRAME PARSER
// Validates slave address, function code, register address & quantity bounds,
// CRC-16/MODBUS, incomplete/truncated tails, invalid CRCs, and concatenated frames.
// ============================================================================

const MODBUS_EXCEPTION_CODES: Record<number, string> = {
  1: 'Illegal Function',
  2: 'Illegal Data Address',
  3: 'Illegal Data Value',
  4: 'Server Device Failure',
  5: 'Acknowledge',
  6: 'Server Device Busy',
  8: 'Memory Parity Error',
  10: 'Gateway Path Unavailable',
  11: 'Gateway Target Device Failed to Respond',
};

const MODBUS_FC_NAMES: Record<number, string> = {
  1: 'Read Coils',
  2: 'Read Discrete Inputs',
  3: 'Read Holding Registers',
  4: 'Read Input Registers',
  5: 'Write Single Coil',
  6: 'Write Single Register',
  15: 'Write Multiple Coils',
  16: 'Write Multiple Registers',
};

export interface ParsedModbusRtuFrame {
  frameIndex: number;
  byteOffset: number;
  byteLength: number;
  rawHex: string;
  slaveAddress: number;
  addressClass: 'broadcast' | 'unicast' | 'reserved_invalid';
  functionCode: number;
  baseFunctionCode: number;
  functionName: string;
  isException: boolean;
  exceptionCode?: number;
  exceptionName?: string;
  directionHint: 'request' | 'response' | 'exception' | 'unknown';
  startAddress?: number;
  quantity?: number;
  byteCount?: number;
  registers?: number[];
  singleValue?: number;
  dataHex: string;
  crc16Valid: boolean;
  crc16ComputedHex: string;
  crc16FrameHex: string;
  semanticValid: boolean;
  validationErrors: string[];
}

export interface ModbusRtuStreamParseResult {
  frames: ParsedModbusRtuFrame[];
  validFrameCount: number;
  invalidFrameCount: number;
  concatenatedFramesDetected: boolean;
  incompleteTailDetected: boolean;
  incompleteTailHex?: string;
  incompleteTailOffset?: number;
  expectedMinimumBytesForTail?: number;
  allValid: boolean;
  warnings: string[];
}

function validateModbusFrameSemantics(
  slaveAddress: number,
  functionCode: number,
  data: Buffer,
  isResponseHint: boolean
): {
  addressClass: 'broadcast' | 'unicast' | 'reserved_invalid';
  directionHint: 'request' | 'response' | 'exception' | 'unknown';
  startAddress?: number;
  quantity?: number;
  byteCount?: number;
  registers?: number[];
  singleValue?: number;
  errors: string[];
} {
  const errors: string[] = [];
  const addressClass: 'broadcast' | 'unicast' | 'reserved_invalid' =
    slaveAddress === 0 ? 'broadcast' : slaveAddress <= 247 ? 'unicast' : 'reserved_invalid';
  if (addressClass === 'reserved_invalid') {
    errors.push(`Reserved/invalid Modbus slave address ${slaveAddress} (valid range 0..247).`);
  }

  const isException = (functionCode & 0x80) !== 0;
  const baseFc = functionCode & 0x7f;
  if (!MODBUS_FC_NAMES[baseFc]) {
    errors.push(`Unsupported or unrecognized Modbus function code 0x${baseFc.toString(16).padStart(2, '0')}.`);
  }

  if (isException) {
    if (data.byteLength !== 1) {
      errors.push(`Modbus exception response must have exactly 1 data byte (got ${data.byteLength}).`);
    }
    return { addressClass, directionHint: 'exception', errors };
  }

  // FC 0x01..0x04: Request = 4 bytes (startAddr uint16BE + qty uint16BE); Response = 1 + byteCount bytes
  if (baseFc >= 1 && baseFc <= 4) {
    if (data.byteLength === 4 && !isResponseHint) {
      const startAddress = data.readUInt16BE(0);
      const quantity = data.readUInt16BE(2);
      const maxQty = baseFc <= 2 ? 2000 : 125;
      if (quantity < 1 || quantity > maxQty) {
        errors.push(`Invalid register/coil quantity ${quantity} for FC 0x0${baseFc} (valid 1..${maxQty}).`);
      }
      if (startAddress + quantity > 0x10000) {
        errors.push(`Register range ${startAddress}..${startAddress + quantity} overflows 16-bit address space.`);
      }
      return { addressClass, directionHint: 'request', startAddress, quantity, errors };
    }
    if (data.byteLength >= 2 && data[0]! === data.byteLength - 1) {
      const byteCount = data[0]!;
      const payload = data.subarray(1);
      const registers =
        (baseFc === 3 || baseFc === 4) && byteCount % 2 === 0
          ? Array.from({ length: byteCount / 2 }, (_, i) => payload.readUInt16BE(i * 2))
          : undefined;
      if ((baseFc === 3 || baseFc === 4) && byteCount % 2 !== 0) {
        errors.push(`FC 0x0${baseFc} response byteCount (${byteCount}) must be even.`);
      }
      return { addressClass, directionHint: 'response', byteCount, registers, errors };
    }
    errors.push(`Invalid PDU length (${data.byteLength} data bytes) for Modbus FC 0x0${baseFc}.`);
    return { addressClass, directionHint: 'unknown', errors };
  }

  // FC 0x05 Write Single Coil / FC 0x06 Write Single Register: always 4 data bytes (addr + value)
  if (baseFc === 5 || baseFc === 6) {
    if (data.byteLength !== 4) {
      errors.push(`Modbus FC 0x0${baseFc} requires exactly 4 data bytes (got ${data.byteLength}).`);
      return { addressClass, directionHint: 'unknown', errors };
    }
    const startAddress = data.readUInt16BE(0);
    const singleValue = data.readUInt16BE(2);
    if (baseFc === 5 && singleValue !== 0x0000 && singleValue !== 0xff00) {
      errors.push(`Modbus FC 0x05 Write Single Coil value must be 0x0000 or 0xFF00 (got 0x${singleValue.toString(16)}).`);
    }
    return { addressClass, directionHint: 'request', startAddress, singleValue, errors };
  }

  // FC 0x0F (15) Write Multiple Coils / FC 0x10 (16) Write Multiple Registers
  if (baseFc === 15 || baseFc === 16) {
    if (data.byteLength === 4) {
      // Response: startAddress + quantity
      return {
        addressClass,
        directionHint: 'response',
        startAddress: data.readUInt16BE(0),
        quantity: data.readUInt16BE(2),
        errors,
      };
    }
    if (data.byteLength >= 6) {
      const startAddress = data.readUInt16BE(0);
      const quantity = data.readUInt16BE(2);
      const byteCount = data.readUInt8(4);
      const payload = data.subarray(5);
      if (payload.byteLength !== byteCount) {
        errors.push(`FC 0x${baseFc.toString(16)} byteCount (${byteCount}) does not match data length (${payload.byteLength}).`);
      }
      if (baseFc === 16 && (quantity < 1 || quantity > 123 || byteCount !== quantity * 2)) {
        errors.push(`FC 0x10 Write Multiple Registers requires quantity 1..123 and byteCount=2*quantity.`);
      }
      const registers =
        baseFc === 16 && payload.byteLength % 2 === 0
          ? Array.from({ length: payload.byteLength / 2 }, (_, i) => payload.readUInt16BE(i * 2))
          : undefined;
      return { addressClass, directionHint: 'request', startAddress, quantity, byteCount, registers, errors };
    }
    errors.push(`Invalid PDU length (${data.byteLength} data bytes) for FC 0x${baseFc.toString(16)}.`);
    return { addressClass, directionHint: 'unknown', errors };
  }

  return { addressClass, directionHint: 'unknown', errors };
}

function candidateFrameLengthsAt(buf: Buffer, offset: number): Array<{ length: number; isResponse: boolean }> {
  const remaining = buf.byteLength - offset;
  if (remaining < 4) return [];
  const fc = buf[offset + 1]!;
  const isException = (fc & 0x80) !== 0;
  const baseFc = fc & 0x7f;
  const out: Array<{ length: number; isResponse: boolean }> = [];

  if (isException) {
    if (remaining >= 5) out.push({ length: 5, isResponse: true });
    return out;
  }
  if (baseFc >= 1 && baseFc <= 4) {
    // Request is always 8 bytes (addr + fc + 2B start + 2B qty + 2B crc)
    if (remaining >= 8) out.push({ length: 8, isResponse: false });
    // Response is 5 + byteCount bytes (addr + fc + 1B count + countB data + 2B crc)
    if (remaining >= 5) {
      const bc = buf[offset + 2]!;
      const respLen = 5 + bc;
      if (bc >= 1 && respLen <= remaining && respLen <= 256) {
        out.push({ length: respLen, isResponse: true });
      }
    }
    return out;
  }
  if (baseFc === 5 || baseFc === 6) {
    if (remaining >= 8) out.push({ length: 8, isResponse: false });
    return out;
  }
  if (baseFc === 15 || baseFc === 16) {
    // Request is 9 + byteCount bytes
    if (remaining >= 9) {
      const bc = buf[offset + 6]!;
      const reqLen = 9 + bc;
      if (bc >= 1 && reqLen <= remaining && reqLen <= 256) {
        out.push({ length: reqLen, isResponse: false });
      }
    }
    // Response is 8 bytes
    if (remaining >= 8) out.push({ length: 8, isResponse: true });
    return out;
  }
  return out;
}

/**
 * Parses single or multiple concatenated Modbus RTU frames with strict per-function-code
 * frame-boundary validation, slave-address/quantity checks, CRC-16/MODBUS verification,
 * and explicit incomplete-tail detection.
 */
export function parseModbusRtuFrames(buf: Buffer): ModbusRtuStreamParseResult {
  const frames: ParsedModbusRtuFrame[] = [];
  const warnings: string[] = [];
  let offset = 0;
  let incompleteTailDetected = false;
  let incompleteTailHex: string | undefined;
  let incompleteTailOffset: number | undefined;
  let expectedMinimumBytesForTail: number | undefined;

  while (offset < buf.byteLength) {
    const remaining = buf.byteLength - offset;
    if (remaining < 4) {
      incompleteTailDetected = true;
      incompleteTailOffset = offset;
      incompleteTailHex = buf.subarray(offset).toString('hex');
      expectedMinimumBytesForTail = 5;
      warnings.push(`Incomplete trailing Modbus RTU fragment (${remaining}B at offset ${offset}; minimum frame is 5B).`);
      break;
    }

    const candidates = candidateFrameLengthsAt(buf, offset);
    let matched: { length: number; isResponse: boolean; crcOk: boolean } | null = null;

    // 1. Prefer any candidate length with a valid CRC-16/MODBUS
    for (const c of candidates) {
      const slice = buf.subarray(offset, offset + c.length);
      if (ChecksumValidator.verifyTrailingChecksum(slice, 'crc16_modbus', 'LE').valid) {
        matched = { ...c, crcOk: true };
        break;
      }
    }

    // 2. If no candidate matched CRC: check if buffer is truncated/incomplete vs single invalid-CRC frame
    if (!matched) {
      const fc = buf[offset + 1]!;
      const baseFc = fc & 0x7f;
      const expectedMin = (fc & 0x80) !== 0 ? 5 : baseFc >= 1 && baseFc <= 6 ? 8 : baseFc === 15 || baseFc === 16 ? 8 : 5;
      if (remaining < expectedMin) {
        incompleteTailDetected = true;
        incompleteTailOffset = offset;
        incompleteTailHex = buf.subarray(offset).toString('hex');
        expectedMinimumBytesForTail = expectedMin;
        warnings.push(
          `Incomplete Modbus RTU frame at offset ${offset}: FC 0x${fc.toString(16).padStart(2, '0')} requires at least ${expectedMin}B, only ${remaining}B available.`
        );
        break;
      }
      // Consume remaining single frame (or expected candidate length) and record invalid CRC / semantics
      const consumeLen = candidates[0]?.length ?? Math.min(remaining, 256);
      matched = { length: consumeLen, isResponse: candidates[0]?.isResponse ?? false, crcOk: false };
    }

    const slice = buf.subarray(offset, offset + matched.length);
    const verify = ChecksumValidator.verifyTrailingChecksum(slice, 'crc16_modbus', 'LE');
    const slaveAddress = slice[0]!;
    const functionCode = slice[1]!;
    const baseFc = functionCode & 0x7f;
    const isException = (functionCode & 0x80) !== 0;
    const data = slice.subarray(2, slice.byteLength - 2);
    const sem = validateModbusFrameSemantics(slaveAddress, functionCode, data, matched.isResponse);
    const validationErrors = [...sem.errors];
    if (!verify.valid) {
      validationErrors.unshift(
        `Modbus RTU CRC-16/MODBUS mismatch: computed 0x${verify.computedHex}, frame 0x${verify.expectedHex}.`
      );
    }

    const exceptionCode = isException && data.byteLength >= 1 ? data[0] : undefined;
    frames.push({
      frameIndex: frames.length,
      byteOffset: offset,
      byteLength: slice.byteLength,
      rawHex: slice.toString('hex'),
      slaveAddress,
      addressClass: sem.addressClass,
      functionCode,
      baseFunctionCode: baseFc,
      functionName: MODBUS_FC_NAMES[baseFc] ?? `Unknown FC 0x${baseFc.toString(16)}`,
      isException,
      exceptionCode,
      exceptionName: exceptionCode !== undefined ? MODBUS_EXCEPTION_CODES[exceptionCode] ?? 'Unknown Exception' : undefined,
      directionHint: sem.directionHint,
      startAddress: sem.startAddress,
      quantity: sem.quantity,
      byteCount: sem.byteCount,
      registers: sem.registers,
      singleValue: sem.singleValue,
      dataHex: data.toString('hex'),
      crc16Valid: verify.valid,
      crc16ComputedHex: verify.computedHex,
      crc16FrameHex: verify.expectedHex,
      semanticValid: verify.valid && validationErrors.length === 0,
      validationErrors,
    });

    if (validationErrors.length > 0) {
      warnings.push(...validationErrors.map((e) => `Frame #${frames.length - 1}: ${e}`));
    }

    offset += matched.length;
    if (!verify.valid) {
      // Stop walking after a corrupt frame so we don't hallucinate boundaries from garbage
      if (offset < buf.byteLength) {
        incompleteTailDetected = true;
        incompleteTailOffset = offset;
        incompleteTailHex = buf.subarray(offset).toString('hex');
      }
      break;
    }
  }

  const validFrameCount = frames.filter((f) => f.semanticValid).length;
  const invalidFrameCount = frames.length - validFrameCount;

  return {
    frames,
    validFrameCount,
    invalidFrameCount,
    concatenatedFramesDetected: frames.length > 1,
    incompleteTailDetected,
    incompleteTailHex,
    incompleteTailOffset,
    expectedMinimumBytesForTail,
    allValid: frames.length > 0 && invalidFrameCount === 0 && !incompleteTailDetected,
    warnings,
  };
}

// ============================================================================
// EXTENDED BYTE-PRESERVING CODECS:
// hex, binary_bits, base64, base64url, text_encoding (ASCII/UTF-8/UTF-16), ieee754
// ============================================================================

export const hexCodec: UbdeCodecPlugin = {
  formatId: 'hex',
  name: 'Hexadecimal (Base16)',
  spec: 'RFC 4648 Section 8 Hexadecimal Encoding (byte-preserving)',
  supportsEncode: true,
  supportsDecode: true,
  supportsStreaming: true,
  builtIn: true,
  detect(): UbdeRecognitionCandidate | null {
    return null; // Explicit format selection so raw binary/ASCII is never hijacked
  },
  decode(buf) {
    const rawText = buf.toString('ascii').trim();
    const clean = rawText.replace(/[\s:-]+/g, '').replace(/^0x/i, '');
    if (clean.length > 0 && clean.length % 2 === 0 && /^[0-9a-fA-F]+$/.test(clean)) {
      const decodedBytes = Buffer.from(clean, 'hex');
      const plain = {
        encoding: 'hex',
        decodedHex: decodedBytes.toString('hex'),
        decodedByteLength: decodedBytes.byteLength,
        decodedUtf8Preview: decodedBytes.toString('utf8'),
        originalHex: buf.toString('hex'),
      };
      return { root: simplePlainToNode(plain), plainValue: plain, lossless: true, warnings: [], protocolHint: 'hex' };
    }
    // Also support representing raw binary buffer as hex cleanly
    const plain = {
      encoding: 'raw_to_hex',
      decodedHex: buf.toString('hex'),
      decodedByteLength: buf.byteLength,
      originalHex: buf.toString('hex'),
    };
    return { root: simplePlainToNode(plain), plainValue: plain, lossless: true, warnings: [], protocolHint: 'hex' };
  },
  encode(input) {
    const raw = isIrEnvelope(input) ? input.plainValue : input;
    if (typeof raw === 'string') {
      const clean = raw.replace(/[\s:-]+/g, '').replace(/^0x/i, '');
      if (!/^[0-9a-fA-F]*$/.test(clean) || clean.length % 2 !== 0) {
        throw new UbdeBoundsError('UBDE_INVALID_HEX', 'Invalid hexadecimal string.');
      }
      return { buffer: Buffer.from(clean.toLowerCase(), 'ascii'), warnings: [] };
    }
    const obj = (raw ?? {}) as Record<string, unknown>;
    if (typeof obj.originalHex === 'string' && obj.encoding === 'hex') {
      return { buffer: Buffer.from(obj.originalHex, 'hex'), warnings: [] };
    }
    if (typeof obj.decodedHex === 'string') {
      return { buffer: Buffer.from(obj.decodedHex.toLowerCase(), 'ascii'), warnings: [] };
    }
    return { buffer: Buffer.from(Buffer.from(JSON.stringify(raw ?? {}), 'utf8').toString('hex'), 'ascii'), warnings: [] };
  },
};

export const binaryBitsCodec: UbdeCodecPlugin = {
  formatId: 'binary_bits',
  name: 'Binary Bit-String (Base2)',
  spec: 'Byte-aligned 8-bit binary string representation (MSB-first)',
  supportsEncode: true,
  supportsDecode: true,
  supportsStreaming: true,
  builtIn: true,
  detect(buf): UbdeRecognitionCandidate | null {
    if (buf.byteLength < 16 || buf.byteLength > 4096) return null;
    const text = buf.toString('ascii').trim();
    const compact = text.replace(/\s+/g, '');
    if (compact.length >= 16 && compact.length % 8 === 0 && /^[01]+$/.test(compact)) {
      return {
        format: 'binary_bits',
        confidence: 0.88,
        reason: `Byte-aligned ${compact.length}-bit binary bit-string (${compact.length / 8} bytes).`,
        protocolHint: 'binary_bits',
      };
    }
    return null;
  },
  decode(buf) {
    const text = buf.toString('ascii').trim();
    const compact = text.replace(/\s+/g, '');
    let rawBytes: Buffer;
    let mode: 'bitstring_text' | 'raw_bytes';
    if (compact.length > 0 && compact.length % 8 === 0 && /^[01]+$/.test(compact)) {
      mode = 'bitstring_text';
      rawBytes = Buffer.alloc(compact.length / 8);
      for (let i = 0; i < rawBytes.byteLength; i++) {
        rawBytes[i] = parseInt(compact.slice(i * 8, i * 8 + 8), 2);
      }
    } else {
      mode = 'raw_bytes';
      rawBytes = buf;
    }
    const bitString = Array.from(rawBytes, (b) => b.toString(2).padStart(8, '0')).join(' ');
    const plain = {
      encoding: 'binary_bits',
      mode,
      bitString,
      decodedHex: rawBytes.toString('hex'),
      byteLength: rawBytes.byteLength,
      originalHex: buf.toString('hex'),
    };
    return { root: simplePlainToNode(plain), plainValue: plain, lossless: true, warnings: [], protocolHint: 'binary_bits' };
  },
  encode(input) {
    const raw = isIrEnvelope(input) ? input.plainValue : input;
    if (typeof raw === 'string') {
      const compact = raw.replace(/\s+/g, '');
      if (compact.length % 8 !== 0 || !/^[01]*$/.test(compact)) {
        throw new UbdeBoundsError('UBDE_INVALID_BITSTRING', 'Binary bit-string must be a multiple of 8 bits (0/1 only).');
      }
      const bytes = Buffer.alloc(compact.length / 8);
      for (let i = 0; i < bytes.byteLength; i++) bytes[i] = parseInt(compact.slice(i * 8, i * 8 + 8), 2);
      return { buffer: bytes, warnings: [] };
    }
    const obj = (raw ?? {}) as Record<string, unknown>;
    if (typeof obj.originalHex === 'string' && obj.mode === 'bitstring_text') {
      return { buffer: Buffer.from(obj.originalHex, 'hex'), warnings: [] };
    }
    if (typeof obj.decodedHex === 'string') {
      const bytes = Buffer.from(obj.decodedHex, 'hex');
      const bits = Array.from(bytes, (b) => b.toString(2).padStart(8, '0')).join(' ');
      return { buffer: Buffer.from(bits, 'ascii'), warnings: [] };
    }
    const bytes = Buffer.from(JSON.stringify(raw ?? {}), 'utf8');
    return { buffer: Buffer.from(Array.from(bytes, (b) => b.toString(2).padStart(8, '0')).join(' '), 'ascii'), warnings: [] };
  },
};

export const base64Codec: UbdeCodecPlugin = {
  formatId: 'base64',
  name: 'Base64 (RFC 4648)',
  spec: 'RFC 4648 Section 4 Standard Base64 (byte-preserving)',
  supportsEncode: true,
  supportsDecode: true,
  supportsStreaming: true,
  builtIn: true,
  detect(): UbdeRecognitionCandidate | null {
    return null;
  },
  decode(buf) {
    const text = buf.toString('ascii').trim();
    if (text.length === 0 || (text.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(text))) {
      const decoded = Buffer.from(text, 'base64');
      const canonical = decoded.toString('base64');
      const plain = {
        encoding: 'base64',
        base64: text,
        decodedHex: decoded.toString('hex'),
        decodedByteLength: decoded.byteLength,
        canonicalMatch: canonical === text,
        originalHex: buf.toString('hex'),
      };
      return { root: simplePlainToNode(plain), plainValue: plain, lossless: canonical === text, warnings: [], protocolHint: 'base64' };
    }
    throw new UbdeBoundsError('UBDE_INVALID_BASE64', 'Input is not a valid RFC 4648 Base64 string.');
  },
  encode(input) {
    const raw = isIrEnvelope(input) ? input.plainValue : input;
    if (typeof raw === 'string') {
      return { buffer: Buffer.from(Buffer.from(raw, 'utf8').toString('base64'), 'ascii'), warnings: [] };
    }
    const obj = (raw ?? {}) as Record<string, unknown>;
    if (typeof obj.decodedHex === 'string') {
      return { buffer: Buffer.from(Buffer.from(obj.decodedHex, 'hex').toString('base64'), 'ascii'), warnings: [] };
    }
    if (typeof obj.base64 === 'string') {
      return { buffer: Buffer.from(obj.base64, 'ascii'), warnings: [] };
    }
    return { buffer: Buffer.from(Buffer.from(JSON.stringify(raw ?? {}), 'utf8').toString('base64'), 'ascii'), warnings: [] };
  },
};

export const base64UrlCodec: UbdeCodecPlugin = {
  formatId: 'base64url',
  name: 'Base64URL (RFC 4648 §5)',
  spec: 'RFC 4648 Section 5 URL/Filename-safe Base64URL (byte-preserving)',
  supportsEncode: true,
  supportsDecode: true,
  supportsStreaming: true,
  builtIn: true,
  detect(): UbdeRecognitionCandidate | null {
    return null;
  },
  decode(buf) {
    const text = buf.toString('ascii').trim();
    if (text.length === 0 || /^[A-Za-z0-9_-]+={0,2}$/.test(text)) {
      const decoded = Buffer.from(text, 'base64url');
      const canonical = decoded.toString('base64url');
      const plain = {
        encoding: 'base64url',
        base64url: text,
        decodedHex: decoded.toString('hex'),
        decodedByteLength: decoded.byteLength,
        canonicalMatch: canonical === text.replace(/=+$/, ''),
        originalHex: buf.toString('hex'),
      };
      return { root: simplePlainToNode(plain), plainValue: plain, lossless: true, warnings: [], protocolHint: 'base64url' };
    }
    throw new UbdeBoundsError('UBDE_INVALID_BASE64URL', 'Input is not a valid RFC 4648 Base64URL string.');
  },
  encode(input) {
    const raw = isIrEnvelope(input) ? input.plainValue : input;
    if (typeof raw === 'string') {
      return { buffer: Buffer.from(Buffer.from(raw, 'utf8').toString('base64url'), 'ascii'), warnings: [] };
    }
    const obj = (raw ?? {}) as Record<string, unknown>;
    if (typeof obj.decodedHex === 'string') {
      return { buffer: Buffer.from(Buffer.from(obj.decodedHex, 'hex').toString('base64url'), 'ascii'), warnings: [] };
    }
    if (typeof obj.base64url === 'string') {
      return { buffer: Buffer.from(obj.base64url, 'ascii'), warnings: [] };
    }
    return { buffer: Buffer.from(Buffer.from(JSON.stringify(raw ?? {}), 'utf8').toString('base64url'), 'ascii'), warnings: [] };
  },
};

export const textEncodingCodec: UbdeCodecPlugin = {
  formatId: 'text_encoding',
  name: 'Unicode & ASCII Text (ASCII / UTF-8 / UTF-16LE / UTF-16BE)',
  spec: 'RFC 3629 UTF-8, RFC 2781 UTF-16LE/BE (BOM-aware), US-ASCII',
  supportsEncode: true,
  supportsDecode: true,
  supportsStreaming: true,
  builtIn: true,
  detect(buf): UbdeRecognitionCandidate | null {
    // Auto-detect only explicit UTF-16 BOMs so JSON/CBOR/ASCII protocols aren't overridden
    if (buf.byteLength >= 4 && buf.byteLength % 2 === 0) {
      if (buf[0] === 0xff && buf[1] === 0xfe) {
        return { format: 'text_encoding', confidence: 0.94, reason: 'UTF-16LE BOM (0xFF 0xFE) detected.', protocolHint: 'utf16le' };
      }
      if (buf[0] === 0xfe && buf[1] === 0xff) {
        return { format: 'text_encoding', confidence: 0.94, reason: 'UTF-16BE BOM (0xFE 0xFF) detected.', protocolHint: 'utf16be' };
      }
    }
    return null;
  },
  decode(buf, options) {
    let charset: 'ascii' | 'utf8' | 'utf16le' | 'utf16be' = 'utf8';
    let hasBom = false;
    let body = buf;

    if (buf.byteLength >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
      charset = 'utf16le';
      hasBom = true;
      body = buf.subarray(2);
    } else if (buf.byteLength >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
      charset = 'utf16be';
      hasBom = true;
      body = buf.subarray(2);
    } else if (buf.byteLength >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
      charset = 'utf8';
      hasBom = true;
      body = buf.subarray(3);
    } else if (options.endianness && buf.byteLength >= 2 && buf.byteLength % 2 === 0) {
      // Heuristic: alternating NUL bytes indicate BOM-less UTF-16
      let evenZero = 0;
      let oddZero = 0;
      for (let i = 0; i < buf.byteLength; i += 2) {
        if (buf[i] === 0) evenZero++;
        if (buf[i + 1] === 0) oddZero++;
      }
      const pairs = buf.byteLength / 2;
      if (oddZero / pairs >= 0.7 && evenZero / pairs <= 0.1) charset = 'utf16le';
      else if (evenZero / pairs >= 0.7 && oddZero / pairs <= 0.1) charset = 'utf16be';
    }

    let text: string;
    if (charset === 'utf16le') {
      if (body.byteLength % 2 !== 0) {
        throw new UbdeBoundsError('UBDE_INVALID_UTF16', 'UTF-16LE input must have an even byte length.');
      }
      text = body.toString('utf16le');
    } else if (charset === 'utf16be') {
      if (body.byteLength % 2 !== 0) {
        throw new UbdeBoundsError('UBDE_INVALID_UTF16', 'UTF-16BE input must have an even byte length.');
      }
      const swapped = EndiannessManager.swapBytes(body, 2);
      text = swapped.toString('utf16le');
    } else {
      const isPureAscii = !hasBom && Array.from(body).every((b) => b <= 0x7f);
      charset = isPureAscii ? 'ascii' : 'utf8';
      text = body.toString('utf8');
    }

    const plain = {
      charset,
      hasBom,
      text,
      byteLength: buf.byteLength,
      originalHex: buf.toString('hex'),
    };
    return {
      root: simplePlainToNode(plain),
      plainValue: plain,
      lossless: true,
      warnings: [],
      protocolHint: charset,
    };
  },
  encode(input) {
    const raw = isIrEnvelope(input) ? input.plainValue : input;
    const obj = (typeof raw === 'string' ? { charset: 'utf8', text: raw, hasBom: false } : raw ?? {}) as Record<string, unknown>;
    const charset = String(obj.charset ?? 'utf8').toLowerCase();
    const text = String(obj.text ?? '');
    const hasBom = Boolean(obj.hasBom);

    if (charset === 'utf16le') {
      const body = Buffer.from(text, 'utf16le');
      return { buffer: hasBom ? Buffer.concat([Buffer.from([0xff, 0xfe]), body]) : body, warnings: [] };
    }
    if (charset === 'utf16be') {
      const body = EndiannessManager.swapBytes(Buffer.from(text, 'utf16le'), 2);
      return { buffer: hasBom ? Buffer.concat([Buffer.from([0xfe, 0xff]), body]) : body, warnings: [] };
    }
    if (charset === 'ascii') {
      return { buffer: Buffer.from(text, 'ascii'), warnings: [] };
    }
    const body = Buffer.from(text, 'utf8');
    return { buffer: hasBom ? Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), body]) : body, warnings: [] };
  },
};

export const ieee754Codec: UbdeCodecPlugin = {
  formatId: 'ieee754',
  name: 'IEEE 754 Floating-Point (Half / Single / Double)',
  spec: 'IEEE 754-2008 binary16, binary32, binary64 (LE & BE, bit-exact)',
  supportsEncode: true,
  supportsDecode: true,
  supportsStreaming: true,
  builtIn: true,
  detect(): UbdeRecognitionCandidate | null {
    return null;
  },
  decode(buf, options) {
    const endian: Endianness = options.endianness ?? 'LE';
    const precision: 'half' | 'single' | 'double' =
      buf.byteLength === 2 ? 'half' : buf.byteLength === 4 ? 'single' : buf.byteLength === 8 ? 'double' : 'single';
    const width = precision === 'half' ? 2 : precision === 'single' ? 4 : 8;
    if (buf.byteLength < width || buf.byteLength % width !== 0) {
      throw new UbdeBoundsError(
        'UBDE_INVALID_IEEE754_LENGTH',
        `IEEE 754 buffer length (${buf.byteLength}B) must be a non-zero multiple of 2, 4, or 8 bytes.`
      );
    }
    const values = [];
    for (let off = 0; off < buf.byteLength; off += width) {
      values.push(decomposeIeee754(buf, off, precision, endian));
    }
    const first = values[0]!;
    const plain = {
      precision,
      endianness: endian,
      value: values.length === 1 ? first.value : values.map((v) => v.value),
      decomposition: values.length === 1 ? first : values,
      originalHex: buf.toString('hex'),
    };
    return {
      root: simplePlainToNode(plain),
      plainValue: plain,
      lossless: true,
      warnings: [],
      protocolHint: `ieee754_${precision}_${endian.toLowerCase()}`,
    };
  },
  encode(input, options) {
    const raw = isIrEnvelope(input) ? input.plainValue : input;
    const obj = (typeof raw === 'number' ? { value: raw, precision: 'single' } : raw ?? {}) as Record<string, unknown>;
    const precision = String(obj.precision ?? 'single') as 'half' | 'single' | 'double';
    const endian: Endianness = (obj.endianness === 'BE' || obj.endianness === 'LE' ? obj.endianness : options.endianness) ?? 'LE';
    const vals = Array.isArray(obj.value) ? obj.value.map(Number) : [Number(obj.value ?? 0)];
    const width = precision === 'half' ? 2 : precision === 'single' ? 4 : 8;
    const out = Buffer.alloc(vals.length * width);

    for (let i = 0; i < vals.length; i++) {
      const v = vals[i]!;
      const off = i * width;
      if (precision === 'half') {
        EndiannessManager.writeFloat16(out, v, off, endian);
      } else if (precision === 'single') {
        if (endian === 'BE') out.writeFloatBE(v, off);
        else out.writeFloatLE(v, off);
      } else {
        if (endian === 'BE') out.writeDoubleBE(v, off);
        else out.writeDoubleLE(v, off);
      }
    }
    return { buffer: out, warnings: [] };
  },
};

export const EXTENDED_UBDE_CODECS: readonly UbdeCodecPlugin[] = [
  textEncodingCodec,
  binaryBitsCodec,
  hexCodec,
  base64Codec,
  base64UrlCodec,
  ieee754Codec,
];
