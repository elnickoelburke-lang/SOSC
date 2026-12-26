import zlib from 'node:zlib';
import { BinaryStreamReader, BinaryStreamWriter, UbdeBoundsError } from './primitives.js';
import {
  DEFAULT_UBDE_SECURITY_LIMITS,
  UbdeDecodeOptions,
  UbdeDecodeResult,
  UbdeFramingConfig,
  UbdeSecurityLimits,
  UbdeStreamMonitorSnapshot,
} from './types.js';

/**
 * Bounded gzip/deflate decompression guard preventing zip-bomb / decompression-bomb DoS.
 * Enforces both maxDecompressedBytes and maxDecompressionRatio fail-closed.
 */
export function safeDecompress(
  compressed: Buffer,
  algorithm: 'gzip' | 'deflate' | 'deflate_raw' = 'gzip',
  limits?: Partial<UbdeSecurityLimits>
): Buffer {
  const effective: UbdeSecurityLimits = { ...DEFAULT_UBDE_SECURITY_LIMITS, ...limits };
  if (compressed.byteLength > effective.maxInputBytes) {
    throw new UbdeBoundsError(
      'UBDE_INPUT_TOO_LARGE',
      `Compressed input (${compressed.byteLength} bytes) exceeds limit (${effective.maxInputBytes} bytes).`
    );
  }
  const maxAllowedByRatio = Math.max(4096, compressed.byteLength * effective.maxDecompressionRatio);
  const hardCap = Math.min(effective.maxDecompressedBytes, maxAllowedByRatio);

  try {
    const out =
      algorithm === 'gzip'
        ? zlib.gunzipSync(compressed, { maxOutputLength: hardCap })
        : algorithm === 'deflate_raw'
          ? zlib.inflateRawSync(compressed, { maxOutputLength: hardCap })
          : zlib.inflateSync(compressed, { maxOutputLength: hardCap });
    if (out.byteLength > hardCap) {
      throw new UbdeBoundsError(
        'UBDE_DECOMPRESSION_BOMB',
        `Decompressed output (${out.byteLength} bytes) exceeds security cap (${hardCap} bytes).`
      );
    }
    return out;
  } catch (err) {
    if (err instanceof UbdeBoundsError) throw err;
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ERR_BUFFER_TOO_LARGE') {
      throw new UbdeBoundsError(
        'UBDE_DECOMPRESSION_BOMB',
        `Decompression aborted: output exceeds bounded security limit (${hardCap} bytes, max ratio ${effective.maxDecompressionRatio}x).`
      );
    }
    throw new UbdeBoundsError('UBDE_DECOMPRESSION_FAILED', `Decompression failed: ${(err as Error).message}`);
  }
}

/**
 * COBS (Consistent Overhead Byte Stuffing) encode/decode helpers.
 * Zero bytes never appear inside a COBS-encoded frame, enabling 0x00 frame delimiters.
 */
export function cobsEncode(input: Buffer): Buffer {
  const out: number[] = [];
  let codeIndex = 0;
  out.push(0);
  let code = 1;
  for (let i = 0; i < input.byteLength; i++) {
    const byte = input[i]!;
    if (byte === 0) {
      out[codeIndex] = code;
      codeIndex = out.length;
      out.push(0);
      code = 1;
    } else {
      out.push(byte);
      code++;
      if (code === 0xff) {
        out[codeIndex] = code;
        codeIndex = out.length;
        out.push(0);
        code = 1;
      }
    }
  }
  out[codeIndex] = code;
  return Buffer.from(out);
}

export function cobsDecode(encoded: Buffer): Buffer {
  if (encoded.byteLength === 0) return Buffer.alloc(0);
  const out: number[] = [];
  let idx = 0;
  while (idx < encoded.byteLength) {
    const code = encoded[idx]!;
    if (code === 0) {
      throw new UbdeBoundsError('UBDE_COBS_INVALID', 'Unexpected 0x00 byte inside COBS payload.');
    }
    idx++;
    const copyLen = code - 1;
    if (idx + copyLen > encoded.byteLength) {
      throw new UbdeBoundsError('UBDE_COBS_TRUNCATED', 'COBS frame truncated before block completion.');
    }
    for (let i = 0; i < copyLen; i++) {
      const b = encoded[idx++]!;
      if (b === 0) {
        throw new UbdeBoundsError('UBDE_COBS_INVALID', 'Unexpected 0x00 byte inside COBS data block.');
      }
      out.push(b);
    }
    if (code < 0xff && idx < encoded.byteLength) {
      out.push(0);
    }
  }
  return Buffer.from(out);
}

/**
 * HDLC (RFC 1662 / 0x7E flag, 0x7D escape XOR 0x20) byte-stuffing helpers.
 */
export function hdlcFrame(payload: Buffer): Buffer {
  const out: number[] = [0x7e];
  for (let i = 0; i < payload.byteLength; i++) {
    const b = payload[i]!;
    if (b === 0x7e || b === 0x7d) {
      out.push(0x7d, b ^ 0x20);
    } else {
      out.push(b);
    }
  }
  out.push(0x7e);
  return Buffer.from(out);
}

export function hdlcUnescape(escaped: Buffer): Buffer {
  const out: number[] = [];
  for (let i = 0; i < escaped.byteLength; i++) {
    const b = escaped[i]!;
    if (b === 0x7d) {
      if (i + 1 >= escaped.byteLength) {
        throw new UbdeBoundsError('UBDE_HDLC_TRUNCATED', 'Trailing HDLC escape octet 0x7D.');
      }
      out.push(escaped[++i]! ^ 0x20);
    } else {
      out.push(b);
    }
  }
  return Buffer.from(out);
}

/**
 * FrameDisassembler wraps raw application payloads into transport-safe wire frames
 * (length-prefixed, delimiter-framed, HDLC 0x7E, COBS 0x00, or fixed-size).
 */
export class FrameDisassembler {
  private readonly config: UbdeFramingConfig;
  private readonly limits: UbdeSecurityLimits;

  constructor(config: UbdeFramingConfig, limits?: Partial<UbdeSecurityLimits>) {
    this.config = config;
    this.limits = { ...DEFAULT_UBDE_SECURITY_LIMITS, ...limits };
  }

  frame(payload: Buffer): Buffer {
    const maxFrame = this.config.maxFrameBytes ?? this.limits.maxOutputBytes;
    if (payload.byteLength > maxFrame) {
      throw new UbdeBoundsError(
        'UBDE_FRAME_TOO_LARGE',
        `Frame payload (${payload.byteLength} bytes) exceeds maxFrameBytes (${maxFrame}).`
      );
    }

    switch (this.config.mode) {
      case 'length_prefix_u16be': {
        const w = new BinaryStreamWriter({ endianness: 'BE', limits: this.limits });
        const len = this.config.includeLengthPrefixInLength ? payload.byteLength + 2 : payload.byteLength;
        w.writeUInt16(len, 'BE').writeBytes(payload);
        return w.toBuffer();
      }
      case 'length_prefix_u16le': {
        const w = new BinaryStreamWriter({ endianness: 'LE', limits: this.limits });
        const len = this.config.includeLengthPrefixInLength ? payload.byteLength + 2 : payload.byteLength;
        w.writeUInt16(len, 'LE').writeBytes(payload);
        return w.toBuffer();
      }
      case 'length_prefix_u32be': {
        const w = new BinaryStreamWriter({ endianness: 'BE', limits: this.limits });
        const len = this.config.includeLengthPrefixInLength ? payload.byteLength + 4 : payload.byteLength;
        w.writeUInt32(len, 'BE').writeBytes(payload);
        return w.toBuffer();
      }
      case 'length_prefix_u32le': {
        const w = new BinaryStreamWriter({ endianness: 'LE', limits: this.limits });
        const len = this.config.includeLengthPrefixInLength ? payload.byteLength + 4 : payload.byteLength;
        w.writeUInt32(len, 'LE').writeBytes(payload);
        return w.toBuffer();
      }
      case 'length_prefix_varint': {
        const w = new BinaryStreamWriter({ limits: this.limits });
        w.writeVarint(payload.byteLength).writeBytes(payload);
        return w.toBuffer();
      }
      case 'delimiter': {
        const delim = Buffer.from(this.config.delimiterHex ?? '0a', 'hex');
        if (delim.byteLength === 0) {
          throw new UbdeBoundsError('UBDE_INVALID_FRAMING', 'Delimiter framing requires a non-empty delimiter.');
        }
        return Buffer.concat([payload, delim]);
      }
      case 'hdlc_7e':
        return hdlcFrame(payload);
      case 'cobs':
        return Buffer.concat([cobsEncode(payload), Buffer.from([0x00])]);
      case 'fixed_size': {
        const size = this.config.fixedSizeBytes;
        if (!size || size < 1) {
          throw new UbdeBoundsError('UBDE_INVALID_FRAMING', 'fixed_size framing requires fixedSizeBytes >= 1.');
        }
        if (payload.byteLength > size) {
          throw new UbdeBoundsError(
            'UBDE_FRAME_TOO_LARGE',
            `Payload (${payload.byteLength} bytes) exceeds fixed_size (${size} bytes).`
          );
        }
        const out = Buffer.alloc(size, 0);
        payload.copy(out, 0);
        return out;
      }
    }
  }
}

/**
 * Stateful, memory-bounded FrameAssembler that ingests arbitrary fragmented/partial
 * binary chunks (even 1 byte at a time) and emits complete validated frames without
 * unbounded memory growth.
 */
export class FrameAssembler {
  private buffer: Buffer = Buffer.alloc(0);
  private readonly config: UbdeFramingConfig;
  private readonly limits: UbdeSecurityLimits;
  private readonly maxBufferBytes: number;
  private readonly maxFrameBytes: number;

  constructor(config: UbdeFramingConfig, limits?: Partial<UbdeSecurityLimits>) {
    this.config = config;
    this.limits = { ...DEFAULT_UBDE_SECURITY_LIMITS, ...limits };
    this.maxBufferBytes = config.maxBufferBytes ?? this.limits.maxStreamBufferBytes;
    this.maxFrameBytes = config.maxFrameBytes ?? this.limits.maxInputBytes;
  }

  get bufferedBytes(): number {
    return this.buffer.byteLength;
  }

  reset(): void {
    this.buffer = Buffer.alloc(0);
  }

  push(chunk: Buffer): Buffer[] {
    if (chunk.byteLength === 0) return [];
    if (this.buffer.byteLength + chunk.byteLength > this.maxBufferBytes) {
      throw new UbdeBoundsError(
        'UBDE_STREAM_BUFFER_OVERFLOW',
        `Stream buffer (${this.buffer.byteLength + chunk.byteLength} bytes) exceeds maxBufferBytes (${this.maxBufferBytes}).`
      );
    }

    this.buffer = this.buffer.byteLength === 0 ? Buffer.from(chunk) : Buffer.concat([this.buffer, chunk]);
    const frames: Buffer[] = [];

    while (frames.length < this.limits.maxFramesPerChunk) {
      const next = this.tryExtractFrame();
      if (!next) break;
      frames.push(next);
    }

    if (frames.length >= this.limits.maxFramesPerChunk && this.buffer.byteLength > 0) {
      // Remain bounded; caller can call flushRemaining or push empty/next chunk safely
      const probe = this.tryExtractFrame();
      if (probe) {
        throw new UbdeBoundsError(
          'UBDE_TOO_MANY_FRAMES',
          `Chunk produced more than maxFramesPerChunk (${this.limits.maxFramesPerChunk}) frames.`
        );
      }
    }

    return frames;
  }

  private tryExtractFrame(): Buffer | null {
    switch (this.config.mode) {
      case 'length_prefix_u16be':
      case 'length_prefix_u16le': {
        if (this.buffer.byteLength < 2) return null;
        const rawLen =
          this.config.mode === 'length_prefix_u16be'
            ? this.buffer.readUInt16BE(0)
            : this.buffer.readUInt16LE(0);
        const payloadLen = this.config.includeLengthPrefixInLength ? rawLen - 2 : rawLen;
        if (payloadLen < 0 || payloadLen > this.maxFrameBytes) {
          throw new UbdeBoundsError(
            'UBDE_FRAME_TOO_LARGE',
            `Declared length-prefix frame size (${payloadLen}) is invalid or exceeds ${this.maxFrameBytes}.`
          );
        }
        if (this.buffer.byteLength < 2 + payloadLen) return null;
        const frame = Buffer.from(this.buffer.subarray(2, 2 + payloadLen));
        this.buffer = Buffer.from(this.buffer.subarray(2 + payloadLen));
        return frame;
      }

      case 'length_prefix_u32be':
      case 'length_prefix_u32le': {
        if (this.buffer.byteLength < 4) return null;
        const rawLen =
          this.config.mode === 'length_prefix_u32be'
            ? this.buffer.readUInt32BE(0)
            : this.buffer.readUInt32LE(0);
        const payloadLen = this.config.includeLengthPrefixInLength ? rawLen - 4 : rawLen;
        if (payloadLen < 0 || payloadLen > this.maxFrameBytes) {
          throw new UbdeBoundsError(
            'UBDE_FRAME_TOO_LARGE',
            `Declared u32 length-prefix frame size (${payloadLen}) is invalid or exceeds ${this.maxFrameBytes}.`
          );
        }
        if (this.buffer.byteLength < 4 + payloadLen) return null;
        const frame = Buffer.from(this.buffer.subarray(4, 4 + payloadLen));
        this.buffer = Buffer.from(this.buffer.subarray(4 + payloadLen));
        return frame;
      }

      case 'length_prefix_varint': {
        if (this.buffer.byteLength === 0) return null;
        // Check if a complete varint is present before invoking reader
        let complete = false;
        let varintLen = 0;
        for (let i = 0; i < Math.min(10, this.buffer.byteLength); i++) {
          varintLen++;
          if ((this.buffer[i]! & 0x80) === 0) {
            complete = true;
            break;
          }
        }
        if (!complete) {
          if (this.buffer.byteLength >= 10) {
            throw new UbdeBoundsError('UBDE_VARINT_OVERFLOW', 'Frame length varint exceeds 10 bytes.');
          }
          return null;
        }
        const reader = new BinaryStreamReader(this.buffer.subarray(0, varintLen), { limits: this.limits });
        const payloadLen = reader.readVarintSafeNumber();
        if (payloadLen > this.maxFrameBytes) {
          throw new UbdeBoundsError(
            'UBDE_FRAME_TOO_LARGE',
            `Declared varint frame length (${payloadLen}) exceeds ${this.maxFrameBytes}.`
          );
        }
        if (this.buffer.byteLength < varintLen + payloadLen) return null;
        const frame = Buffer.from(this.buffer.subarray(varintLen, varintLen + payloadLen));
        this.buffer = Buffer.from(this.buffer.subarray(varintLen + payloadLen));
        return frame;
      }

      case 'delimiter': {
        const delim = Buffer.from(this.config.delimiterHex ?? '0a', 'hex');
        if (delim.byteLength === 0) {
          throw new UbdeBoundsError('UBDE_INVALID_FRAMING', 'Delimiter cannot be empty.');
        }
        const idx = this.buffer.indexOf(delim);
        if (idx === -1) {
          if (this.buffer.byteLength > this.maxFrameBytes) {
            throw new UbdeBoundsError(
              'UBDE_FRAME_TOO_LARGE',
              `Delimiter not found within maxFrameBytes (${this.maxFrameBytes}).`
            );
          }
          return null;
        }
        if (idx > this.maxFrameBytes) {
          throw new UbdeBoundsError(
            'UBDE_FRAME_TOO_LARGE',
            `Delimited frame (${idx} bytes) exceeds maxFrameBytes (${this.maxFrameBytes}).`
          );
        }
        const frame = Buffer.from(this.buffer.subarray(0, idx));
        this.buffer = Buffer.from(this.buffer.subarray(idx + delim.byteLength));
        return frame;
      }

      case 'hdlc_7e': {
        const start = this.buffer.indexOf(0x7e);
        if (start === -1) {
          this.buffer = Buffer.alloc(0);
          return null;
        }
        if (start > 0) {
          this.buffer = Buffer.from(this.buffer.subarray(start));
        }
        // Skip consecutive leading 0x7e flags
        let payloadStart = 1;
        while (payloadStart < this.buffer.byteLength && this.buffer[payloadStart] === 0x7e) {
          payloadStart++;
        }
        if (payloadStart > 1) {
          this.buffer = Buffer.from(this.buffer.subarray(payloadStart - 1));
        }
        const end = this.buffer.indexOf(0x7e, 1);
        if (end === -1) return null;
        const escaped = this.buffer.subarray(1, end);
        // Keep the closing 0x7e in case next frame shares flag, or drop if followed by another 0x7e
        const nextOffset = end + 1 < this.buffer.byteLength && this.buffer[end + 1] === 0x7e ? end + 1 : end;
        this.buffer = Buffer.from(this.buffer.subarray(nextOffset));
        const unescaped = hdlcUnescape(escaped);
        if (unescaped.byteLength > this.maxFrameBytes) {
          throw new UbdeBoundsError(
            'UBDE_FRAME_TOO_LARGE',
            `HDLC frame (${unescaped.byteLength} bytes) exceeds maxFrameBytes (${this.maxFrameBytes}).`
          );
        }
        return unescaped;
      }

      case 'cobs': {
        const zeroIdx = this.buffer.indexOf(0x00);
        if (zeroIdx === -1) {
          if (this.buffer.byteLength > this.maxFrameBytes + 16) {
            throw new UbdeBoundsError(
              'UBDE_FRAME_TOO_LARGE',
              `COBS stream exceeded maxFrameBytes (${this.maxFrameBytes}) without 0x00 delimiter.`
            );
          }
          return null;
        }
        const encoded = Buffer.from(this.buffer.subarray(0, zeroIdx));
        this.buffer = Buffer.from(this.buffer.subarray(zeroIdx + 1));
        if (encoded.byteLength === 0) return this.tryExtractFrame();
        const decoded = cobsDecode(encoded);
        if (decoded.byteLength > this.maxFrameBytes) {
          throw new UbdeBoundsError(
            'UBDE_FRAME_TOO_LARGE',
            `COBS decoded frame (${decoded.byteLength} bytes) exceeds maxFrameBytes (${this.maxFrameBytes}).`
          );
        }
        return decoded;
      }

      case 'fixed_size': {
        const size = this.config.fixedSizeBytes;
        if (!size || size < 1) {
          throw new UbdeBoundsError('UBDE_INVALID_FRAMING', 'fixed_size framing requires fixedSizeBytes >= 1.');
        }
        if (this.buffer.byteLength < size) return null;
        const frame = Buffer.from(this.buffer.subarray(0, size));
        this.buffer = Buffer.from(this.buffer.subarray(size));
        return frame;
      }
    }
  }
}

/**
 * StreamingCodecPipeline couples FrameAssembler with an incremental decoder callback
 * so continuous binary streams are processed frame-by-frame with bounded memory.
 */
export class StreamingCodecPipeline {
  readonly streamId: string;
  readonly framing: UbdeFramingConfig;
  readonly decodeOptions: UbdeDecodeOptions;
  private readonly assembler: FrameAssembler;
  private readonly decodeFn: (frame: Buffer, options: UbdeDecodeOptions) => UbdeDecodeResult;
  private bytesIngested = 0;
  private framesAssembled = 0;
  private framesDecoded = 0;
  private decodeErrors = 0;
  private readonly createdAt = new Date().toISOString();
  private lastActivityAt = this.createdAt;

  constructor(params: {
    streamId: string;
    framing: UbdeFramingConfig;
    decodeOptions?: UbdeDecodeOptions;
    limits?: Partial<UbdeSecurityLimits>;
    decodeFn: (frame: Buffer, options: UbdeDecodeOptions) => UbdeDecodeResult;
  }) {
    this.streamId = params.streamId;
    this.framing = params.framing;
    this.decodeOptions = params.decodeOptions ?? {};
    this.assembler = new FrameAssembler(params.framing, params.limits);
    this.decodeFn = params.decodeFn;
  }

  ingest(chunk: Buffer): { frames: Buffer[]; decoded: UbdeDecodeResult[]; snapshot: UbdeStreamMonitorSnapshot } {
    this.bytesIngested += chunk.byteLength;
    this.lastActivityAt = new Date().toISOString();
    const frames = this.assembler.push(chunk);
    this.framesAssembled += frames.length;

    const decoded: UbdeDecodeResult[] = [];
    for (const frame of frames) {
      const res = this.decodeFn(frame, this.decodeOptions);
      if (res.ok) this.framesDecoded++;
      else this.decodeErrors++;
      decoded.push(res);
    }

    return { frames, decoded, snapshot: this.getSnapshot() };
  }

  reset(): void {
    this.assembler.reset();
    this.lastActivityAt = new Date().toISOString();
  }

  getSnapshot(): UbdeStreamMonitorSnapshot {
    return {
      streamId: this.streamId,
      framingMode: this.framing.mode,
      targetFormat: this.decodeOptions.format,
      bytesIngested: this.bytesIngested,
      framesAssembled: this.framesAssembled,
      framesDecoded: this.framesDecoded,
      decodeErrors: this.decodeErrors,
      bufferedBytes: this.assembler.bufferedBytes,
      createdAt: this.createdAt,
      lastActivityAt: this.lastActivityAt,
    };
  }
}
