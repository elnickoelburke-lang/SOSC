import fs from 'node:fs/promises';
import { UmadeBinaryFormat, UmadeCpuArchitecture, UmadeOperatingSystem } from './types.js';

export interface InspectedBinaryHeader {
  inspected: boolean;
  detectedFormat: UmadeBinaryFormat | 'unknown';
  detectedOsHints: UmadeOperatingSystem[];
  detectedArchitectures: UmadeCpuArchitecture[];
  endianness: 'LE' | 'BE' | 'mixed' | 'unknown';
  wordSizeBits: 32 | 64 | 'mixed' | 'unknown';
  isUniversalFat: boolean;
  headerSizeBytes: number;
  notes: string[];
}

export interface BinaryHeaderVerificationResult {
  matchesManifest: boolean;
  inspection: InspectedBinaryHeader;
  mismatches: string[];
}

function mapElfMachine(eMachine: number): UmadeCpuArchitecture {
  switch (eMachine) {
    case 0x3e:
      return 'x86_64';
    case 0x03:
      return 'x86';
    case 0xb7:
      return 'arm64';
    case 0x28:
      return 'arm32';
    case 0xf3:
      return 'riscv64';
    case 0x102:
      return 'loongarch64';
    default:
      return 'unknown';
  }
}

function mapPeMachine(machine: number): UmadeCpuArchitecture {
  switch (machine) {
    case 0x8664:
      return 'x86_64';
    case 0x014c:
      return 'x86';
    case 0xaa64:
      return 'arm64';
    case 0x01c0:
    case 0x01c4:
      return 'arm32';
    default:
      return 'unknown';
  }
}

function mapMachoCpuType(cputype: number): UmadeCpuArchitecture {
  const masked = cputype >>> 0;
  if (masked === 0x01000007) return 'x86_64';
  if (masked === 0x0100000c) return 'arm64';
  if (masked === 0x00000007) return 'x86';
  if (masked === 0x0000000c) return 'arm32';
  return 'unknown';
}

/**
 * Inspects actual executable binary magic bytes and architecture headers from a Buffer:
 * - ELF32 / ELF64 (Linux / Android native binaries)
 * - PE32 / PE32+ (Windows executables / DLLs)
 * - Mach-O 64-bit (macOS single-arch binaries)
 * - Apple Universal Fat Mach-O (multi-arch slices)
 * - ZIP / APK / AAB container headers
 */
export function inspectBinaryHeaderBuffer(buf: Buffer): InspectedBinaryHeader {
  const notes: string[] = [];
  if (buf.byteLength < 4) {
    return {
      inspected: false,
      detectedFormat: 'unknown',
      detectedOsHints: [],
      detectedArchitectures: [],
      endianness: 'unknown',
      wordSizeBits: 'unknown',
      isUniversalFat: false,
      headerSizeBytes: buf.byteLength,
      notes: ['Buffer smaller than 4 bytes; cannot identify executable header.'],
    };
  }

  // 1. ELF (0x7f 'E' 'L' 'F')
  if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    if (buf.byteLength < 20) {
      return {
        inspected: false,
        detectedFormat: 'unknown',
        detectedOsHints: [],
        detectedArchitectures: [],
        endianness: 'unknown',
        wordSizeBits: 'unknown',
        isUniversalFat: false,
        headerSizeBytes: buf.byteLength,
        notes: ['Truncated ELF header (<20 bytes).'],
      };
    }
    const eiClass = buf[4];
    const eiData = buf[5];
    const endianness: 'LE' | 'BE' | 'unknown' = eiData === 1 ? 'LE' : eiData === 2 ? 'BE' : 'unknown';
    const wordSizeBits: 32 | 64 | 'unknown' = eiClass === 1 ? 32 : eiClass === 2 ? 64 : 'unknown';
    const eMachine = endianness === 'BE' ? buf.readUInt16BE(18) : buf.readUInt16LE(18);
    const arch = mapElfMachine(eMachine);
    notes.push(`Parsed ELF${wordSizeBits} header (endian=${endianness}, e_machine=0x${eMachine.toString(16)}, arch=${arch}).`);
    return {
      inspected: true,
      detectedFormat: wordSizeBits === 32 ? 'elf32' : 'elf64',
      detectedOsHints: ['linux', 'android'],
      detectedArchitectures: arch !== 'unknown' ? [arch] : [],
      endianness,
      wordSizeBits,
      isUniversalFat: false,
      headerSizeBytes: buf.byteLength,
      notes,
    };
  }

  // 2. PE ('M' 'Z')
  if (buf[0] === 0x4d && buf[1] === 0x5a) {
    if (buf.byteLength < 0x40) {
      return {
        inspected: false,
        detectedFormat: 'unknown',
        detectedOsHints: [],
        detectedArchitectures: [],
        endianness: 'LE',
        wordSizeBits: 'unknown',
        isUniversalFat: false,
        headerSizeBytes: buf.byteLength,
        notes: ['Truncated DOS/PE header.'],
      };
    }
    const peOffset = buf.readUInt32LE(0x3c);
    if (
      peOffset + 26 <= buf.byteLength &&
      buf[peOffset] === 0x50 &&
      buf[peOffset + 1] === 0x45 &&
      buf[peOffset + 2] === 0x00 &&
      buf[peOffset + 3] === 0x00
    ) {
      const machine = buf.readUInt16LE(peOffset + 4);
      const optMagic = peOffset + 26 <= buf.byteLength ? buf.readUInt16LE(peOffset + 24) : 0;
      const isPe64 = optMagic === 0x20b || machine === 0x8664 || machine === 0xaa64;
      const arch = mapPeMachine(machine);
      notes.push(`Parsed PE${isPe64 ? '64' : '32'} header (machine=0x${machine.toString(16)}, arch=${arch}).`);
      return {
        inspected: true,
        detectedFormat: isPe64 ? 'pe64' : 'pe32',
        detectedOsHints: ['windows'],
        detectedArchitectures: arch !== 'unknown' ? [arch] : [],
        endianness: 'LE',
        wordSizeBits: isPe64 ? 64 : 32,
        isUniversalFat: false,
        headerSizeBytes: buf.byteLength,
        notes,
      };
    }
  }

  // 3. Mach-O 64-bit & Universal Fat Mach-O
  const magicBE = buf.readUInt32BE(0);
  const magicLE = buf.readUInt32LE(0);

  // Universal Fat Mach-O (0xCAFEBABE big-endian, nfat_arch at offset 4)
  if (magicBE === 0xcafebabe && buf.byteLength >= 8) {
    const nfatArch = buf.readUInt32BE(4);
    if (nfatArch >= 1 && nfatArch <= 16) {
      const archs = new Set<UmadeCpuArchitecture>();
      for (let i = 0; i < nfatArch; i++) {
        const off = 8 + i * 20;
        if (off + 4 <= buf.byteLength) {
          const cputype = buf.readUInt32BE(off);
          const mapped = mapMachoCpuType(cputype);
          if (mapped !== 'unknown') archs.add(mapped);
        }
      }
      const archList = Array.from(archs);
      notes.push(`Parsed Universal Fat Mach-O (${nfatArch} slice(s): ${archList.join(', ') || 'unknown'}).`);
      return {
        inspected: true,
        detectedFormat: 'macho-universal',
        detectedOsHints: ['macos'],
        detectedArchitectures: archList,
        endianness: 'mixed',
        wordSizeBits: 64,
        isUniversalFat: true,
        headerSizeBytes: buf.byteLength,
        notes,
      };
    }
  }

  // Single-arch Mach-O 64-bit (0xFEEDFACF BE or 0xCFFAEDFE -> readUInt32LE === 0xFEEDFACF)
  if ((magicLE === 0xfeedfacf || magicBE === 0xfeedfacf) && buf.byteLength >= 8) {
    const isLE = magicLE === 0xfeedfacf;
    const cputype = isLE ? buf.readUInt32LE(4) : buf.readUInt32BE(4);
    const arch = mapMachoCpuType(cputype);
    notes.push(`Parsed Mach-O 64-bit header (endian=${isLE ? 'LE' : 'BE'}, arch=${arch}).`);
    return {
      inspected: true,
      detectedFormat: 'macho64',
      detectedOsHints: ['macos'],
      detectedArchitectures: arch !== 'unknown' ? [arch] : [],
      endianness: isLE ? 'LE' : 'BE',
      wordSizeBits: 64,
      isUniversalFat: false,
      headerSizeBytes: buf.byteLength,
      notes,
    };
  }

  // 4. ZIP / APK / AAB container (PK\x03\x04)
  if (buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) {
    const preview = buf.toString('latin1');
    const isBundle = preview.includes('BundleConfig.pb') || preview.includes('base/manifest/');
    const detectedArchs: UmadeCpuArchitecture[] = [];
    if (preview.includes('lib/arm64-v8a/')) detectedArchs.push('arm64');
    if (preview.includes('lib/armeabi-v7a/')) detectedArchs.push('arm32');
    if (preview.includes('lib/x86_64/')) detectedArchs.push('x86_64');
    if (preview.includes('lib/x86/')) detectedArchs.push('x86');
    notes.push(`Parsed ZIP/${isBundle ? 'AAB' : 'APK'} container header.`);
    return {
      inspected: true,
      detectedFormat: isBundle ? 'aab' : 'apk',
      detectedOsHints: ['android'],
      detectedArchitectures: detectedArchs,
      endianness: 'LE',
      wordSizeBits: 'mixed',
      isUniversalFat: detectedArchs.length > 1,
      headerSizeBytes: buf.byteLength,
      notes,
    };
  }

  return {
    inspected: false,
    detectedFormat: 'unknown',
    detectedOsHints: [],
    detectedArchitectures: [],
    endianness: 'unknown',
    wordSizeBits: 'unknown',
    isUniversalFat: false,
    headerSizeBytes: buf.byteLength,
    notes: [`Unrecognized executable magic bytes: ${buf.subarray(0, 4).toString('hex')}.`],
  };
}

export async function inspectBinaryHeaderFile(filePath: string): Promise<InspectedBinaryHeader> {
  const handle = await fs.open(filePath, 'r');
  try {
    const buffer = Buffer.alloc(4096);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    return inspectBinaryHeaderBuffer(buffer.subarray(0, bytesRead));
  } finally {
    await handle.close();
  }
}

export function verifyHeaderAgainstManifest(
  inspection: InspectedBinaryHeader,
  expected: {
    fileFormat: UmadeBinaryFormat;
    os: UmadeOperatingSystem;
    cpuArch: UmadeCpuArchitecture;
    supportedArchitectures?: UmadeCpuArchitecture[];
  }
): BinaryHeaderVerificationResult {
  const mismatches: string[] = [];
  if (!inspection.inspected || inspection.detectedFormat === 'unknown') {
    mismatches.push(`Binary file header could not be parsed (expected format "${expected.fileFormat}").`);
    return { matchesManifest: false, inspection, mismatches };
  }

  const formatMatches =
    inspection.detectedFormat === expected.fileFormat ||
    ((expected.fileFormat === 'apk' || expected.fileFormat === 'aab') &&
      (inspection.detectedFormat === 'apk' || inspection.detectedFormat === 'aab'));
  if (!formatMatches) {
    mismatches.push(
      `Executable format mismatch: manifest claims "${expected.fileFormat}" but binary header is "${inspection.detectedFormat}".`
    );
  }

  if (inspection.detectedOsHints.length > 0 && !inspection.detectedOsHints.includes(expected.os)) {
    mismatches.push(
      `Target OS mismatch: manifest claims "${expected.os}" but binary header indicates ${inspection.detectedOsHints.join('/')}.`
    );
  }

  if (expected.fileFormat === 'macho-universal') {
    const expectedSlices = expected.supportedArchitectures ?? ['arm64', 'x86_64'];
    for (const slice of expectedSlices) {
      if (!inspection.detectedArchitectures.includes(slice)) {
        mismatches.push(`Universal Mach-O header is missing declared slice "${slice}".`);
      }
    }
  } else if (
    expected.cpuArch !== 'universal' &&
    inspection.detectedArchitectures.length > 0 &&
    !inspection.detectedArchitectures.includes(expected.cpuArch)
  ) {
    mismatches.push(
      `CPU architecture mismatch: manifest claims "${expected.cpuArch}" but binary header encodes "${inspection.detectedArchitectures.join(', ')}".`
    );
  }

  return {
    matchesManifest: mismatches.length === 0,
    inspection,
    mismatches,
  };
}
