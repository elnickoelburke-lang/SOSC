import crypto from 'node:crypto';
import {
  computeHartXorChecksum,
  computeModbusCrc16,
  computeProfibusFcs,
} from '../upf/industrial-protocols.js';
import { Endianness, UbdeChecksumAlgorithm, UbdeIntegrityReport } from './types.js';

// Precomputed IEEE 802.3 CRC-32 lookup table (polynomial 0xEDB88320, reflected)
const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC32_TABLE[i] = c >>> 0;
}

/**
 * Unified ChecksumValidator reusing existing SoSC UPF industrial checksums
 * (CRC-16/MODBUS, PROFIBUS FCS, HART XOR-8) alongside CRC-8, CRC-16/CCITT-FALSE,
 * IEEE CRC-32, Adler-32, and RFC 1071 IPv4 Header Checksum.
 */
export class ChecksumValidator {
  static crc8(buf: Buffer, poly = 0x07, init = 0x00): number {
    let crc = init & 0xff;
    for (let i = 0; i < buf.byteLength; i++) {
      crc ^= buf[i]!;
      for (let b = 0; b < 8; b++) {
        crc = (crc & 0x80) !== 0 ? ((crc << 1) ^ poly) & 0xff : (crc << 1) & 0xff;
      }
    }
    return crc & 0xff;
  }

  static crc16Modbus(buf: Buffer): number {
    return computeModbusCrc16(buf);
  }

  /** CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, non-reflected). */
  static crc16Ccitt(buf: Buffer): number {
    let crc = 0xffff;
    for (let i = 0; i < buf.byteLength; i++) {
      crc ^= buf[i]! << 8;
      for (let b = 0; b < 8; b++) {
        crc = (crc & 0x8000) !== 0 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
      }
    }
    return crc & 0xffff;
  }

  /** IEEE 802.3 CRC-32 (ZIP / Ethernet / PNG / gzip). */
  static crc32(buf: Buffer): number {
    let crc = 0xffffffff;
    for (let i = 0; i < buf.byteLength; i++) {
      crc = CRC32_TABLE[(crc ^ buf[i]!) & 0xff]! ^ (crc >>> 8);
    }
    return (crc ^ 0xffffffff) >>> 0;
  }

  /** RFC 1950 Adler-32. */
  static adler32(buf: Buffer): number {
    let a = 1;
    let b = 0;
    const MOD = 65521;
    for (let i = 0; i < buf.byteLength; i++) {
      a = (a + buf[i]!) % MOD;
      b = (b + a) % MOD;
    }
    return (((b << 16) | a) >>> 0);
  }

  /** RFC 1071 16-bit one's complement Internet checksum (IPv4 / ICMP / TCP / UDP). */
  static ipv4HeaderChecksum(buf: Buffer): number {
    let sum = 0;
    for (let i = 0; i < buf.byteLength; i += 2) {
      const hi = buf[i]!;
      const lo = i + 1 < buf.byteLength ? buf[i + 1]! : 0;
      sum += (hi << 8) | lo;
      while (sum > 0xffff) {
        sum = (sum & 0xffff) + (sum >>> 16);
      }
    }
    return (~sum) & 0xffff;
  }

  static compute(algorithm: UbdeChecksumAlgorithm, buf: Buffer): { value: number; widthBytes: 1 | 2 | 4; hex: string } {
    switch (algorithm) {
      case 'crc8': {
        const value = ChecksumValidator.crc8(buf);
        return { value, widthBytes: 1, hex: value.toString(16).padStart(2, '0') };
      }
      case 'xor8': {
        const value = computeHartXorChecksum(buf);
        return { value, widthBytes: 1, hex: value.toString(16).padStart(2, '0') };
      }
      case 'profibus_fcs': {
        const value = computeProfibusFcs(buf);
        return { value, widthBytes: 1, hex: value.toString(16).padStart(2, '0') };
      }
      case 'crc16_modbus': {
        const value = ChecksumValidator.crc16Modbus(buf);
        return { value, widthBytes: 2, hex: value.toString(16).padStart(4, '0') };
      }
      case 'crc16_ccitt': {
        const value = ChecksumValidator.crc16Ccitt(buf);
        return { value, widthBytes: 2, hex: value.toString(16).padStart(4, '0') };
      }
      case 'ipv4_header': {
        const value = ChecksumValidator.ipv4HeaderChecksum(buf);
        return { value, widthBytes: 2, hex: value.toString(16).padStart(4, '0') };
      }
      case 'crc32': {
        const value = ChecksumValidator.crc32(buf);
        return { value, widthBytes: 4, hex: value.toString(16).padStart(8, '0') };
      }
      case 'adler32': {
        const value = ChecksumValidator.adler32(buf);
        return { value, widthBytes: 4, hex: value.toString(16).padStart(8, '0') };
      }
    }
  }

  static appendChecksum(buf: Buffer, algorithm: UbdeChecksumAlgorithm, endianness: Endianness = 'BE'): Buffer {
    const { value, widthBytes } = ChecksumValidator.compute(algorithm, buf);
    const tail = Buffer.allocUnsafe(widthBytes);
    // Modbus CRC-16 is little-endian on the wire by spec unless overridden
    const effectiveEndian: Endianness = algorithm === 'crc16_modbus' ? 'LE' : endianness;
    if (widthBytes === 1) tail.writeUInt8(value, 0);
    else if (widthBytes === 2) {
      if (effectiveEndian === 'BE') tail.writeUInt16BE(value, 0);
      else tail.writeUInt16LE(value, 0);
    } else {
      if (effectiveEndian === 'BE') tail.writeUInt32BE(value >>> 0, 0);
      else tail.writeUInt32LE(value >>> 0, 0);
    }
    return Buffer.concat([buf, tail]);
  }

  static verifyTrailingChecksum(
    buf: Buffer,
    algorithm: UbdeChecksumAlgorithm,
    endianness: Endianness = 'BE'
  ): { valid: boolean; payload: Buffer; computedHex: string; expectedHex: string } {
    const probe = ChecksumValidator.compute(algorithm, Buffer.alloc(0));
    if (buf.byteLength < probe.widthBytes) {
      return {
        valid: false,
        payload: Buffer.alloc(0),
        computedHex: '',
        expectedHex: '',
      };
    }
    const payload = buf.subarray(0, buf.byteLength - probe.widthBytes);
    const tail = buf.subarray(buf.byteLength - probe.widthBytes);
    const computed = ChecksumValidator.compute(algorithm, payload);
    const effectiveEndian: Endianness = algorithm === 'crc16_modbus' ? 'LE' : endianness;
    let expectedVal = 0;
    if (probe.widthBytes === 1) expectedVal = tail.readUInt8(0);
    else if (probe.widthBytes === 2) {
      expectedVal = effectiveEndian === 'BE' ? tail.readUInt16BE(0) : tail.readUInt16LE(0);
    } else {
      expectedVal = effectiveEndian === 'BE' ? tail.readUInt32BE(0) : tail.readUInt32LE(0);
    }
    const expectedHex = expectedVal.toString(16).padStart(probe.widthBytes * 2, '0');
    return {
      valid: computed.value === expectedVal,
      payload,
      computedHex: computed.hex,
      expectedHex,
    };
  }
}

/**
 * Cryptographic & framing BinaryIntegrityVerifier (SHA-256, SHA-512, HMAC-SHA256, Ed25519).
 */
export class BinaryIntegrityVerifier {
  static sha256Hex(buf: Buffer): string {
    return crypto.createHash('sha256').update(buf).digest('hex');
  }

  static sha512Hex(buf: Buffer): string {
    return crypto.createHash('sha512').update(buf).digest('hex');
  }

  static computeHmacSha256Hex(buf: Buffer, secret: string | Buffer): string {
    return crypto.createHmac('sha256', secret).update(buf).digest('hex');
  }

  static verifyHmacSha256(buf: Buffer, secret: string | Buffer, expectedHex: string): boolean {
    const computed = Buffer.from(BinaryIntegrityVerifier.computeHmacSha256Hex(buf, secret), 'hex');
    const expected = Buffer.from(expectedHex.replace(/^0x/i, '').trim(), 'hex');
    if (computed.byteLength !== expected.byteLength) return false;
    return crypto.timingSafeEqual(computed, expected);
  }

  static verifyEd25519(buf: Buffer, publicKeyPem: string, signatureBase64: string): boolean {
    try {
      const pub = crypto.createPublicKey(publicKeyPem);
      return crypto.verify(null, buf, pub, Buffer.from(signatureBase64, 'base64'));
    } catch {
      return false;
    }
  }

  static verify(
    buf: Buffer,
    options: {
      includeSha512?: boolean;
      checksumAlgorithm?: UbdeChecksumAlgorithm;
      expectedChecksumHex?: string;
      trailingChecksum?: boolean;
      endianness?: Endianness;
      hmac?: { secret: string | Buffer; expectedHex: string };
      ed25519?: { publicKeyPem: string; signatureBase64: string };
    } = {}
  ): UbdeIntegrityReport {
    const issues: string[] = [];
    const sha256 = BinaryIntegrityVerifier.sha256Hex(buf);
    const sha512 = options.includeSha512 ? BinaryIntegrityVerifier.sha512Hex(buf) : undefined;

    let checksumValid: boolean | undefined;
    let computedChecksumHex: string | undefined;
    let expectedChecksumHex: string | undefined;

    if (options.checksumAlgorithm) {
      if (options.trailingChecksum) {
        const res = ChecksumValidator.verifyTrailingChecksum(
          buf,
          options.checksumAlgorithm,
          options.endianness ?? 'BE'
        );
        checksumValid = res.valid;
        computedChecksumHex = res.computedHex;
        expectedChecksumHex = res.expectedHex;
        if (!res.valid) {
          issues.push(
            `Trailing ${options.checksumAlgorithm} mismatch: computed 0x${res.computedHex} vs packet 0x${res.expectedHex}.`
          );
        }
      } else {
        const res = ChecksumValidator.compute(options.checksumAlgorithm, buf);
        computedChecksumHex = res.hex;
        if (options.expectedChecksumHex) {
          expectedChecksumHex = options.expectedChecksumHex.replace(/^0x/i, '').toLowerCase();
          checksumValid = res.hex.toLowerCase() === expectedChecksumHex;
          if (!checksumValid) {
            issues.push(
              `${options.checksumAlgorithm} mismatch: computed 0x${res.hex} vs expected 0x${expectedChecksumHex}.`
            );
          }
        } else {
          checksumValid = true;
        }
      }
    }

    let hmacValid: boolean | undefined;
    if (options.hmac) {
      hmacValid = BinaryIntegrityVerifier.verifyHmacSha256(buf, options.hmac.secret, options.hmac.expectedHex);
      if (!hmacValid) issues.push('HMAC-SHA256 verification failed.');
    }

    let signatureValid: boolean | undefined;
    if (options.ed25519) {
      signatureValid = BinaryIntegrityVerifier.verifyEd25519(
        buf,
        options.ed25519.publicKeyPem,
        options.ed25519.signatureBase64
      );
      if (!signatureValid) issues.push('Ed25519 digital signature verification failed.');
    }

    return {
      sha256,
      sha512,
      byteLength: buf.byteLength,
      checksumAlgorithm: options.checksumAlgorithm,
      computedChecksumHex,
      expectedChecksumHex,
      checksumValid,
      hmacValid,
      signatureValid,
      verified: issues.length === 0,
      issues,
    };
  }
}
