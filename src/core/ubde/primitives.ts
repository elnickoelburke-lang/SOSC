import {
  DEFAULT_UBDE_SECURITY_LIMITS,
  Endianness,
  UbdeBitFieldSpec,
  UbdeSecurityLimits,
} from './types.js';

export class UbdeBoundsError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'UbdeBoundsError';
    this.code = code;
  }
}

/**
 * Explicit EndiannessManager for safe host/wire byte-order conversion and
 * multi-byte integer/float swapping without mutation surprises.
 */
export class EndiannessManager {
  static hostEndianness(): Endianness {
    const buf = new ArrayBuffer(2);
    new DataView(buf).setInt16(0, 0x0102, true);
    return new Uint8Array(buf)[0] === 0x02 ? 'LE' : 'BE';
  }

  static swapBytes(buf: Buffer, wordSize: 2 | 4 | 8): Buffer {
    if (buf.byteLength % wordSize !== 0) {
      throw new UbdeBoundsError(
        'UBDE_ALIGNMENT_ERROR',
        `Buffer length (${buf.byteLength}) is not aligned to ${wordSize}-byte word boundary.`
      );
    }
    const out = Buffer.from(buf);
    for (let i = 0; i < out.byteLength; i += wordSize) {
      for (let j = 0; j < wordSize / 2; j++) {
        const a = out[i + j]!;
        out[i + j] = out[i + wordSize - 1 - j]!;
        out[i + wordSize - 1 - j] = a;
      }
    }
    return out;
  }

  static convertUInt16(value: number, from: Endianness, to: Endianness): number {
    if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
      throw new UbdeBoundsError('UBDE_INT_OVERFLOW', `uint16 value out of range: ${value}`);
    }
    if (from === to) return value;
    return ((value & 0xff) << 8) | ((value >>> 8) & 0xff);
  }

  static convertUInt32(value: number, from: Endianness, to: Endianness): number {
    if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
      throw new UbdeBoundsError('UBDE_INT_OVERFLOW', `uint32 value out of range: ${value}`);
    }
    if (from === to) return value >>> 0;
    return (
      (((value & 0xff) << 24) |
        ((value & 0xff00) << 8) |
        ((value >>> 8) & 0xff00) |
        ((value >>> 24) & 0xff)) >>>
      0
    );
  }

  static convertBufferEndianness(buf: Buffer, wordSize: 2 | 4 | 8, from: Endianness, to: Endianness): Buffer {
    return from === to ? Buffer.from(buf) : EndiannessManager.swapBytes(buf, wordSize);
  }

  /**
   * Exact IEEE 754 binary16 (half-precision float) bit-level decoder.
   * Handles normals, subnormals, signed zero, +/-Infinity, and quiet/signaling NaN.
   */
  static float16BitsToNumber(bits: number): number {
    const sign = (bits & 0x8000) !== 0 ? -1 : 1;
    const exp = (bits >>> 10) & 0x1f;
    const frac = bits & 0x03ff;
    if (exp === 0) {
      if (frac === 0) return sign === -1 ? -0 : 0;
      return sign * Math.pow(2, -14) * (frac / 1024);
    }
    if (exp === 0x1f) {
      return frac === 0 ? sign * Infinity : Number.NaN;
    }
    return sign * Math.pow(2, exp - 15) * (1 + frac / 1024);
  }

  /**
   * Exact IEEE 754 binary16 (half-precision float) round-to-nearest-even encoder.
   */
  static numberToFloat16Bits(val: number): number {
    if (Number.isNaN(val)) return 0x7e00;
    const f32Buf = Buffer.allocUnsafe(4);
    f32Buf.writeFloatBE(val, 0);
    const bits32 = f32Buf.readUInt32BE(0);
    const sign = (bits32 >>> 16) & 0x8000;
    const exp32 = (bits32 >>> 23) & 0xff;
    const frac32 = bits32 & 0x7fffff;

    if (exp32 === 0xff) {
      // Inf or NaN
      return sign | 0x7c00 | (frac32 !== 0 ? 0x0200 | (frac32 >>> 13) : 0);
    }
    const unbiased = exp32 - 127;
    if (unbiased > 15) {
      return sign | 0x7c00; // Overflow to +/-Infinity
    }
    if (unbiased < -24) {
      return sign; // Underflow to +/-0
    }
    if (unbiased < -14) {
      // Subnormal binary16
      const shift = -14 - unbiased;
      const mant = (0x800000 | frac32) >>> (shift + 13);
      const rem = (0x800000 | frac32) & ((1 << (shift + 13)) - 1);
      const half = 1 << (shift + 12);
      const rounded = rem > half || (rem === half && (mant & 1) === 1) ? mant + 1 : mant;
      return sign | (rounded & 0x03ff);
    }
    const exp16 = unbiased + 15;
    let frac16 = frac32 >>> 13;
    const rem = frac32 & 0x1fff;
    if (rem > 0x1000 || (rem === 0x1000 && (frac16 & 1) === 1)) {
      frac16 += 1;
      if (frac16 === 0x0400) {
        frac16 = 0;
        if (exp16 + 1 >= 0x1f) return sign | 0x7c00;
        return sign | ((exp16 + 1) << 10);
      }
    }
    return sign | (exp16 << 10) | frac16;
  }

  static readFloat16(buf: Buffer, offset: number, endianness: Endianness): number {
    if (offset < 0 || offset + 2 > buf.byteLength) {
      throw new UbdeBoundsError('UBDE_TRUNCATED_INPUT', `Cannot read float16 at offset ${offset} (length ${buf.byteLength}).`);
    }
    const bits = endianness === 'BE' ? buf.readUInt16BE(offset) : buf.readUInt16LE(offset);
    return EndiannessManager.float16BitsToNumber(bits);
  }

  static writeFloat16(buf: Buffer, value: number, offset: number, endianness: Endianness): void {
    if (offset < 0 || offset + 2 > buf.byteLength) {
      throw new UbdeBoundsError('UBDE_TRUNCATED_INPUT', `Cannot write float16 at offset ${offset} (length ${buf.byteLength}).`);
    }
    const bits = EndiannessManager.numberToFloat16Bits(value);
    if (endianness === 'BE') buf.writeUInt16BE(bits, offset);
    else buf.writeUInt16LE(bits, offset);
  }
}

/**
 * Bounds-checked, overflow-safe BinaryStreamReader with configurable default endianness
 * and LEB128/varint/zigzag decoding. Never reads past buffer boundaries.
 */
export class BinaryStreamReader {
  private offset = 0;
  private readonly defaultEndianness: Endianness;
  private readonly maxBytes: number;

  constructor(
    private readonly buf: Buffer,
    options: { endianness?: Endianness; limits?: Partial<UbdeSecurityLimits> } = {}
  ) {
    this.defaultEndianness = options.endianness ?? 'BE';
    this.maxBytes = options.limits?.maxInputBytes ?? DEFAULT_UBDE_SECURITY_LIMITS.maxInputBytes;
    if (buf.byteLength > this.maxBytes) {
      throw new UbdeBoundsError(
        'UBDE_INPUT_TOO_LARGE',
        `Binary payload (${buf.byteLength} bytes) exceeds configured limit (${this.maxBytes} bytes).`
      );
    }
  }

  get position(): number {
    return this.offset;
  }

  get byteLength(): number {
    return this.buf.byteLength;
  }

  get remaining(): number {
    return this.buf.byteLength - this.offset;
  }

  get eof(): boolean {
    return this.offset >= this.buf.byteLength;
  }

  private ensureAvailable(bytes: number): void {
    if (!Number.isInteger(bytes) || bytes < 0) {
      throw new UbdeBoundsError('UBDE_INVALID_LENGTH', `Invalid read length: ${bytes}`);
    }
    if (this.offset + bytes > this.buf.byteLength) {
      throw new UbdeBoundsError(
        'UBDE_TRUNCATED_INPUT',
        `Unexpected EOF at offset ${this.offset}: needed ${bytes} byte(s), only ${this.remaining} remaining.`
      );
    }
  }

  seek(newOffset: number): void {
    if (!Number.isInteger(newOffset) || newOffset < 0 || newOffset > this.buf.byteLength) {
      throw new UbdeBoundsError('UBDE_SEEK_OUT_OF_RANGE', `Seek offset ${newOffset} outside [0, ${this.buf.byteLength}].`);
    }
    this.offset = newOffset;
  }

  skip(bytes: number): void {
    this.ensureAvailable(bytes);
    this.offset += bytes;
  }

  peekUInt8(lookahead = 0): number {
    if (this.offset + lookahead >= this.buf.byteLength || lookahead < 0) {
      throw new UbdeBoundsError('UBDE_TRUNCATED_INPUT', `Cannot peek byte at offset ${this.offset + lookahead}.`);
    }
    return this.buf[this.offset + lookahead]!;
  }

  readUInt8(): number {
    this.ensureAvailable(1);
    const v = this.buf.readUInt8(this.offset);
    this.offset += 1;
    return v;
  }

  readInt8(): number {
    this.ensureAvailable(1);
    const v = this.buf.readInt8(this.offset);
    this.offset += 1;
    return v;
  }

  readUInt16(endianness: Endianness = this.defaultEndianness): number {
    this.ensureAvailable(2);
    const v = endianness === 'BE' ? this.buf.readUInt16BE(this.offset) : this.buf.readUInt16LE(this.offset);
    this.offset += 2;
    return v;
  }

  readInt16(endianness: Endianness = this.defaultEndianness): number {
    this.ensureAvailable(2);
    const v = endianness === 'BE' ? this.buf.readInt16BE(this.offset) : this.buf.readInt16LE(this.offset);
    this.offset += 2;
    return v;
  }

  readUInt32(endianness: Endianness = this.defaultEndianness): number {
    this.ensureAvailable(4);
    const v = endianness === 'BE' ? this.buf.readUInt32BE(this.offset) : this.buf.readUInt32LE(this.offset);
    this.offset += 4;
    return v;
  }

  readInt32(endianness: Endianness = this.defaultEndianness): number {
    this.ensureAvailable(4);
    const v = endianness === 'BE' ? this.buf.readInt32BE(this.offset) : this.buf.readInt32LE(this.offset);
    this.offset += 4;
    return v;
  }

  readBigUInt64(endianness: Endianness = this.defaultEndianness): bigint {
    this.ensureAvailable(8);
    const v = endianness === 'BE' ? this.buf.readBigUInt64BE(this.offset) : this.buf.readBigUInt64LE(this.offset);
    this.offset += 8;
    return v;
  }

  readBigInt64(endianness: Endianness = this.defaultEndianness): bigint {
    this.ensureAvailable(8);
    const v = endianness === 'BE' ? this.buf.readBigInt64BE(this.offset) : this.buf.readBigInt64LE(this.offset);
    this.offset += 8;
    return v;
  }

  readFloat32(endianness: Endianness = this.defaultEndianness): number {
    this.ensureAvailable(4);
    const v = endianness === 'BE' ? this.buf.readFloatBE(this.offset) : this.buf.readFloatLE(this.offset);
    this.offset += 4;
    return v;
  }

  readFloat64(endianness: Endianness = this.defaultEndianness): number {
    this.ensureAvailable(8);
    const v = endianness === 'BE' ? this.buf.readDoubleBE(this.offset) : this.buf.readDoubleLE(this.offset);
    this.offset += 8;
    return v;
  }

  readBytes(length: number): Buffer {
    this.ensureAvailable(length);
    const slice = Buffer.from(this.buf.subarray(this.offset, this.offset + length));
    this.offset += length;
    return slice;
  }

  readUtf8(length: number): string {
    return this.readBytes(length).toString('utf8');
  }

  /** Overflow-protected unsigned varint (up to 64-bit, max 10 bytes per Protobuf spec). */
  readVarintBigInt(): bigint {
    let result = 0n;
    let shift = 0n;
    for (let i = 0; i < 10; i++) {
      const byte = this.readUInt8();
      if (i === 9 && byte > 1) {
        throw new UbdeBoundsError('UBDE_VARINT_OVERFLOW', 'Varint exceeds 64-bit unsigned integer bounds.');
      }
      result |= BigInt(byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) {
        return result;
      }
      shift += 7n;
    }
    throw new UbdeBoundsError('UBDE_VARINT_OVERFLOW', 'Unterminated varint (>10 bytes).');
  }

  readVarintSafeNumber(): number {
    const big = this.readVarintBigInt();
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new UbdeBoundsError('UBDE_INT_OVERFLOW', `Varint ${big.toString()} exceeds MAX_SAFE_INTEGER.`);
    }
    return Number(big);
  }

  readZigZagBigInt(): bigint {
    const u = this.readVarintBigInt();
    return (u >> 1n) ^ -(u & 1n);
  }
}

/**
 * Memory-bounded BinaryStreamWriter supporting incremental chunk accumulation,
 * explicit endianness, integer range checks, and varint/zigzag encoding.
 */
export class BinaryStreamWriter {
  private readonly chunks: Buffer[] = [];
  private totalLength = 0;
  private readonly defaultEndianness: Endianness;
  private readonly maxBytes: number;

  constructor(options: { endianness?: Endianness; limits?: Partial<UbdeSecurityLimits> } = {}) {
    this.defaultEndianness = options.endianness ?? 'BE';
    this.maxBytes = options.limits?.maxOutputBytes ?? DEFAULT_UBDE_SECURITY_LIMITS.maxOutputBytes;
  }

  get byteLength(): number {
    return this.totalLength;
  }

  private pushChunk(chunk: Buffer): void {
    if (this.totalLength + chunk.byteLength > this.maxBytes) {
      throw new UbdeBoundsError(
        'UBDE_OUTPUT_TOO_LARGE',
        `Encoded output exceeds configured memory limit (${this.maxBytes} bytes).`
      );
    }
    this.chunks.push(chunk);
    this.totalLength += chunk.byteLength;
  }

  writeUInt8(value: number): this {
    if (!Number.isInteger(value) || value < 0 || value > 0xff) {
      throw new UbdeBoundsError('UBDE_INT_OVERFLOW', `uint8 out of range: ${value}`);
    }
    const b = Buffer.allocUnsafe(1);
    b.writeUInt8(value, 0);
    this.pushChunk(b);
    return this;
  }

  writeInt8(value: number): this {
    if (!Number.isInteger(value) || value < -128 || value > 127) {
      throw new UbdeBoundsError('UBDE_INT_OVERFLOW', `int8 out of range: ${value}`);
    }
    const b = Buffer.allocUnsafe(1);
    b.writeInt8(value, 0);
    this.pushChunk(b);
    return this;
  }

  writeUInt16(value: number, endianness: Endianness = this.defaultEndianness): this {
    if (!Number.isInteger(value) || value < 0 || value > 0xffff) {
      throw new UbdeBoundsError('UBDE_INT_OVERFLOW', `uint16 out of range: ${value}`);
    }
    const b = Buffer.allocUnsafe(2);
    if (endianness === 'BE') b.writeUInt16BE(value, 0);
    else b.writeUInt16LE(value, 0);
    this.pushChunk(b);
    return this;
  }

  writeInt16(value: number, endianness: Endianness = this.defaultEndianness): this {
    if (!Number.isInteger(value) || value < -32768 || value > 32767) {
      throw new UbdeBoundsError('UBDE_INT_OVERFLOW', `int16 out of range: ${value}`);
    }
    const b = Buffer.allocUnsafe(2);
    if (endianness === 'BE') b.writeInt16BE(value, 0);
    else b.writeInt16LE(value, 0);
    this.pushChunk(b);
    return this;
  }

  writeUInt32(value: number, endianness: Endianness = this.defaultEndianness): this {
    if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
      throw new UbdeBoundsError('UBDE_INT_OVERFLOW', `uint32 out of range: ${value}`);
    }
    const b = Buffer.allocUnsafe(4);
    if (endianness === 'BE') b.writeUInt32BE(value, 0);
    else b.writeUInt32LE(value, 0);
    this.pushChunk(b);
    return this;
  }

  writeInt32(value: number, endianness: Endianness = this.defaultEndianness): this {
    if (!Number.isInteger(value) || value < -2147483648 || value > 2147483647) {
      throw new UbdeBoundsError('UBDE_INT_OVERFLOW', `int32 out of range: ${value}`);
    }
    const b = Buffer.allocUnsafe(4);
    if (endianness === 'BE') b.writeInt32BE(value, 0);
    else b.writeInt32LE(value, 0);
    this.pushChunk(b);
    return this;
  }

  writeBigUInt64(value: bigint, endianness: Endianness = this.defaultEndianness): this {
    if (value < 0n || value > 0xffffffffffffffffn) {
      throw new UbdeBoundsError('UBDE_INT_OVERFLOW', `uint64 out of range: ${value.toString()}`);
    }
    const b = Buffer.allocUnsafe(8);
    if (endianness === 'BE') b.writeBigUInt64BE(value, 0);
    else b.writeBigUInt64LE(value, 0);
    this.pushChunk(b);
    return this;
  }

  writeBigInt64(value: bigint, endianness: Endianness = this.defaultEndianness): this {
    if (value < -(1n << 63n) || value > (1n << 63n) - 1n) {
      throw new UbdeBoundsError('UBDE_INT_OVERFLOW', `int64 out of range: ${value.toString()}`);
    }
    const b = Buffer.allocUnsafe(8);
    if (endianness === 'BE') b.writeBigInt64BE(value, 0);
    else b.writeBigInt64LE(value, 0);
    this.pushChunk(b);
    return this;
  }

  writeFloat32(value: number, endianness: Endianness = this.defaultEndianness): this {
    const b = Buffer.allocUnsafe(4);
    if (endianness === 'BE') b.writeFloatBE(value, 0);
    else b.writeFloatLE(value, 0);
    this.pushChunk(b);
    return this;
  }

  writeFloat64(value: number, endianness: Endianness = this.defaultEndianness): this {
    const b = Buffer.allocUnsafe(8);
    if (endianness === 'BE') b.writeDoubleBE(value, 0);
    else b.writeDoubleLE(value, 0);
    this.pushChunk(b);
    return this;
  }

  writeBytes(data: Buffer | Uint8Array): this {
    this.pushChunk(Buffer.from(data));
    return this;
  }

  writeUtf8(text: string): this {
    this.pushChunk(Buffer.from(text, 'utf8'));
    return this;
  }

  writeVarint(value: number | bigint): this {
    let v = typeof value === 'bigint' ? value : BigInt(value);
    if (v < 0n || v > 0xffffffffffffffffn) {
      throw new UbdeBoundsError('UBDE_INT_OVERFLOW', `Unsigned varint out of range: ${v.toString()}`);
    }
    const bytes: number[] = [];
    do {
      let byte = Number(v & 0x7fn);
      v >>= 7n;
      if (v > 0n) byte |= 0x80;
      bytes.push(byte);
    } while (v > 0n);
    this.pushChunk(Buffer.from(bytes));
    return this;
  }

  writeZigZag(value: number | bigint): this {
    const v = typeof value === 'bigint' ? value : BigInt(value);
    const encoded = v >= 0n ? v << 1n : ((-v) << 1n) - 1n;
    return this.writeVarint(encoded);
  }

  toBuffer(): Buffer {
    return Buffer.concat(this.chunks, this.totalLength);
  }
}

/**
 * MSB-first bit-level extractor & packer for protocol headers, flags, and hardware registers.
 */
export class BitFieldProcessor {
  static extractBits(buf: Buffer, bitOffset: number, bitLength: number, signed = false): number {
    if (!Number.isInteger(bitOffset) || bitOffset < 0 || !Number.isInteger(bitLength) || bitLength < 1 || bitLength > 53) {
      throw new UbdeBoundsError(
        'UBDE_INVALID_BITFIELD',
        `Invalid bitfield specification (offset=${bitOffset}, length=${bitLength}).`
      );
    }
    const totalBits = buf.byteLength * 8;
    if (bitOffset + bitLength > totalBits) {
      throw new UbdeBoundsError(
        'UBDE_TRUNCATED_INPUT',
        `Bitfield [${bitOffset}..${bitOffset + bitLength}) exceeds buffer size (${totalBits} bits).`
      );
    }

    let acc = 0n;
    for (let i = 0; i < bitLength; i++) {
      const absBit = bitOffset + i;
      const byteIndex = Math.floor(absBit / 8);
      const bitInByte = 7 - (absBit % 8);
      const bit = (buf[byteIndex]! >>> bitInByte) & 1;
      acc = (acc << 1n) | BigInt(bit);
    }

    if (signed && bitLength > 1) {
      const signBit = 1n << BigInt(bitLength - 1);
      if ((acc & signBit) !== 0n) {
        acc -= 1n << BigInt(bitLength);
      }
    }
    return Number(acc);
  }

  static writeBits(buf: Buffer, bitOffset: number, bitLength: number, value: number, signed = false): void {
    if (!Number.isInteger(bitOffset) || bitOffset < 0 || !Number.isInteger(bitLength) || bitLength < 1 || bitLength > 53) {
      throw new UbdeBoundsError(
        'UBDE_INVALID_BITFIELD',
        `Invalid bitfield specification (offset=${bitOffset}, length=${bitLength}).`
      );
    }
    const totalBits = buf.byteLength * 8;
    if (bitOffset + bitLength > totalBits) {
      throw new UbdeBoundsError(
        'UBDE_TRUNCATED_INPUT',
        `Bitfield [${bitOffset}..${bitOffset + bitLength}) exceeds buffer size (${totalBits} bits).`
      );
    }

    let v = BigInt(Math.trunc(value));
    if (signed) {
      const min = -(1n << BigInt(bitLength - 1));
      const max = (1n << BigInt(bitLength - 1)) - 1n;
      if (v < min || v > max) {
        throw new UbdeBoundsError('UBDE_INT_OVERFLOW', `Signed ${bitLength}-bit value out of range: ${value}`);
      }
      if (v < 0n) v += 1n << BigInt(bitLength);
    } else {
      const max = (1n << BigInt(bitLength)) - 1n;
      if (v < 0n || v > max) {
        throw new UbdeBoundsError('UBDE_INT_OVERFLOW', `Unsigned ${bitLength}-bit value out of range: ${value}`);
      }
    }

    for (let i = 0; i < bitLength; i++) {
      const absBit = bitOffset + i;
      const byteIndex = Math.floor(absBit / 8);
      const bitInByte = 7 - (absBit % 8);
      const bit = Number((v >> BigInt(bitLength - 1 - i)) & 1n);
      if (bit === 1) {
        buf[byteIndex] = buf[byteIndex]! | (1 << bitInByte);
      } else {
        buf[byteIndex] = buf[byteIndex]! & ~(1 << bitInByte);
      }
    }
  }

  static extractFields(buf: Buffer, specs: UbdeBitFieldSpec[]): Record<string, number> {
    const out: Record<string, number> = {};
    for (const spec of specs) {
      out[spec.name] = BitFieldProcessor.extractBits(buf, spec.bitOffset, spec.bitLength, Boolean(spec.signed));
    }
    return out;
  }

  static packFields(totalBytes: number, specs: UbdeBitFieldSpec[], values: Record<string, number>): Buffer {
    const out = Buffer.alloc(totalBytes, 0);
    for (const spec of specs) {
      const val = values[spec.name] ?? 0;
      BitFieldProcessor.writeBits(out, spec.bitOffset, spec.bitLength, val, Boolean(spec.signed));
    }
    return out;
  }
}
