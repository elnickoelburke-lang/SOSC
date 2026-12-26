import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import {
  inspectHostCpuFeatures,
  probeRuntimeCompatibilityEngines,
} from '../operations/runtime-compat.js';
import {
  UmadeAbiIdentifier,
  UmadeArchitectureProfile,
  UmadeCpuArchitecture,
  UmadeOperatingSystem,
  UmadeTranslationEngineStatus,
} from './types.js';

export function mapNodeArchToUmade(arch: string): UmadeCpuArchitecture {
  switch (arch.toLowerCase()) {
    case 'x64':
    case 'x86_64':
    case 'amd64':
      return 'x86_64';
    case 'ia32':
    case 'x86':
    case 'i686':
    case 'i386':
      return 'x86';
    case 'arm64':
    case 'aarch64':
    case 'arm64-v8a':
      return 'arm64';
    case 'arm':
    case 'arm32':
    case 'armeabi-v7a':
    case 'armv7l':
      return 'arm32';
    case 'riscv64':
      return 'riscv64';
    case 'loong64':
    case 'loongarch64':
      return 'loongarch64';
    default:
      return 'unknown';
  }
}

export function mapPlatformToUmadeOs(platform: string): UmadeOperatingSystem {
  switch (platform.toLowerCase()) {
    case 'linux':
      return 'linux';
    case 'android':
      return 'android';
    case 'win32':
    case 'windows':
      return 'windows';
    case 'darwin':
    case 'macos':
      return 'macos';
    default:
      return 'unknown';
  }
}

function detectLinuxLibc(): { libc: 'glibc' | 'musl' | 'bionic' | 'unknown'; version?: string } {
  try {
    const report = (process as unknown as { report?: { getReport?: () => any } }).report?.getReport?.();
    const glibcVersion = report?.header?.glibcVersionRuntime;
    if (typeof glibcVersion === 'string' && glibcVersion.trim()) {
      return { libc: 'glibc', version: glibcVersion.trim() };
    }
    const sharedObjects: string[] = Array.isArray(report?.sharedObjects) ? report.sharedObjects : [];
    if (sharedObjects.some((so) => /musl/i.test(so))) {
      return { libc: 'musl' };
    }
    if (sharedObjects.some((so) => /bionic|\/system\/lib64\/libc\.so/i.test(so))) {
      return { libc: 'bionic' };
    }
  } catch {
    // Fall through to filesystem check
  }

  try {
    if (fs.existsSync('/lib/ld-musl-x86_64.so.1') || fs.existsSync('/lib/ld-musl-aarch64.so.1')) {
      return { libc: 'musl' };
    }
    if (fs.existsSync('/system/bin/linker64') || fs.existsSync('/system/bin/linker')) {
      return { libc: 'bionic' };
    }
  } catch {
    // Ignore permission errors
  }

  return { libc: 'glibc' };
}

function readLinuxOsRelease(): { name: string; version: string } {
  try {
    const raw = fs.readFileSync('/etc/os-release', 'utf8');
    const nameMatch = raw.match(/^PRETTY_NAME=(?:"([^"]+)"|([^\n]+))/m);
    const verMatch = raw.match(/^VERSION_ID=(?:"([^"]+)"|([^\n]+))/m);
    const name = (nameMatch?.[1] || nameMatch?.[2] || 'Linux').trim();
    const version = (verMatch?.[1] || verMatch?.[2] || os.release()).trim();
    return { name, version };
  } catch {
    return { name: 'Linux', version: os.release() };
  }
}

export function resolveAbiAndCallingConvention(
  targetOs: UmadeOperatingSystem,
  cpuArch: UmadeCpuArchitecture,
  libc?: 'glibc' | 'musl' | 'bionic' | 'msvcrt' | 'libsystem' | 'unknown'
): { abi: UmadeAbiIdentifier; callingConvention: string } {
  if (targetOs === 'android') {
    if (cpuArch === 'arm64') return { abi: 'arm64-v8a', callingConvention: 'AAPCS64 (Android Bionic)' };
    if (cpuArch === 'arm32') return { abi: 'armeabi-v7a', callingConvention: 'AAPCS VFPv3-D16 (Android Bionic)' };
    if (cpuArch === 'x86_64') return { abi: 'android-x86_64', callingConvention: 'System V AMD64 (Android Bionic)' };
    if (cpuArch === 'x86') return { abi: 'android-x86', callingConvention: 'System V i386 (Android Bionic)' };
  }

  if (targetOs === 'linux') {
    const isMusl = libc === 'musl';
    if (cpuArch === 'x86_64') {
      return {
        abi: isMusl ? 'linux-musl-sysv-amd64' : 'linux-gnu-sysv-amd64',
        callingConvention: `System V AMD64 (${isMusl ? 'musl' : 'glibc'})`,
      };
    }
    if (cpuArch === 'arm64') {
      return {
        abi: isMusl ? 'linux-musl-aapcs64' : 'linux-gnu-aapcs64',
        callingConvention: `AAPCS64 (${isMusl ? 'musl' : 'glibc'})`,
      };
    }
    if (cpuArch === 'arm32') {
      return { abi: 'linux-gnu-armhf', callingConvention: 'AAPCS hard-float (armhf)' };
    }
  }

  if (targetOs === 'windows') {
    if (cpuArch === 'x86_64') return { abi: 'win64-msvc-x64', callingConvention: 'Microsoft x64 (LLP64)' };
    if (cpuArch === 'arm64') return { abi: 'win64-msvc-arm64', callingConvention: 'Windows ARM64 AAPCS64 (LLP64)' };
    if (cpuArch === 'x86') return { abi: 'win32-msvc-x86', callingConvention: 'Windows x86 stdcall/cdecl' };
  }

  if (targetOs === 'macos') {
    if (cpuArch === 'arm64') return { abi: 'darwin-macho-arm64', callingConvention: 'Apple ARM64 ABI (Mach-O 64)' };
    if (cpuArch === 'x86_64') return { abi: 'darwin-macho-x86_64', callingConvention: 'System V AMD64 (Mach-O 64)' };
    if (cpuArch === 'universal') {
      return { abi: 'darwin-macho-universal', callingConvention: 'Apple Universal Mach-O (arm64 + x86_64)' };
    }
  }

  return { abi: 'unknown', callingConvention: 'Unknown ABI' };
}

function detectContainerized(): boolean {
  try {
    if (fs.existsSync('/.dockerenv')) return true;
    const cgroup = fs.readFileSync('/proc/1/cgroup', 'utf8');
    return /docker|kubepods|containerd|lxc/i.test(cgroup);
  } catch {
    return false;
  }
}

function probeRosettaOnMacOs(hostOs: UmadeOperatingSystem, hostArch: UmadeCpuArchitecture): boolean {
  if (hostOs !== 'macos' || hostArch !== 'arm64') return false;
  try {
    const out = execFileSync('/usr/sbin/sysctl', ['-n', 'sysctl.proc_translated'], {
      encoding: 'utf8',
      timeout: 1000,
    }).trim();
    return out === '0' || out === '1' || fs.existsSync('/Library/Apple/usr/share/rosetta/rosetta');
  } catch {
    return fs.existsSync('/Library/Apple/usr/share/rosetta/rosetta');
  }
}

/**
 * Probes host translation engines by reusing SoSC's existing `probeRuntimeCompatibilityEngines()`
 * without duplicating binary discovery logic, then enriches with target matrix & authorization defaults.
 */
export function probeUmadeTranslationEngines(
  hostOs: UmadeOperatingSystem,
  hostArch: UmadeCpuArchitecture,
  authorizedEngines: Set<string> = new Set(['fex_emu', 'box64', 'box86', 'qemu_user', 'rosetta2', 'windows_prism'])
): UmadeTranslationEngineStatus[] {
  const existingProbes = probeRuntimeCompatibilityEngines();
  const findProbe = (id: string) => existingProbes.engines.find((p) => p.engineId === id);

  const fexProbe = findProbe('fex_emu');
  const box64Probe = findProbe('box64');
  const qemuProbe = findProbe('qemu_user');
  const rosettaAvailable = probeRosettaOnMacOs(hostOs, hostArch);
  const prismAvailable = hostOs === 'windows' && hostArch === 'arm64';

  const engines: UmadeTranslationEngineStatus[] = [
    {
      engineId: 'fex_emu',
      name: 'FEX-Emu',
      available: Boolean(fexProbe?.installedOnThisHost && hostOs === 'linux' && hostArch === 'arm64'),
      authorized: authorizedEngines.has('fex_emu'),
      executablePath: fexProbe?.detectedBinaryPath ?? undefined,
      supportedHostOs: ['linux'],
      supportedHostArch: ['arm64'],
      supportedGuestTargets: [
        { os: 'linux', cpuArch: 'x86_64', abi: 'linux-gnu-sysv-amd64' },
        { os: 'linux', cpuArch: 'x86' },
      ],
      estimatedOverhead: 'low',
      memoryOverheadMb: 96,
      notes: fexProbe?.limitationNote || 'FEX-Emu x86/x86_64 userspace translator for ARM64 Linux.',
    },
    {
      engineId: 'box64',
      name: 'Box64',
      available: Boolean(box64Probe?.installedOnThisHost && hostOs === 'linux' && hostArch === 'arm64'),
      authorized: authorizedEngines.has('box64'),
      executablePath: box64Probe?.detectedBinaryPath ?? undefined,
      supportedHostOs: ['linux'],
      supportedHostArch: ['arm64'],
      supportedGuestTargets: [{ os: 'linux', cpuArch: 'x86_64', abi: 'linux-gnu-sysv-amd64' }],
      estimatedOverhead: 'low',
      memoryOverheadMb: 64,
      notes: box64Probe?.limitationNote || 'Box64 x86_64 userspace translator for ARM64 Linux.',
    },
    {
      engineId: 'box86',
      name: 'Box86',
      available: Boolean(fs.existsSync('/usr/bin/box86') && hostOs === 'linux' && (hostArch === 'arm32' || hostArch === 'arm64')),
      authorized: authorizedEngines.has('box86'),
      executablePath: fs.existsSync('/usr/bin/box86') ? '/usr/bin/box86' : undefined,
      supportedHostOs: ['linux'],
      supportedHostArch: ['arm32', 'arm64'],
      supportedGuestTargets: [{ os: 'linux', cpuArch: 'x86' }],
      estimatedOverhead: 'low',
      memoryOverheadMb: 48,
      notes: 'Box86 32-bit x86 userspace translator for ARM Linux hosts.',
    },
    {
      engineId: 'qemu_user',
      name: 'QEMU User-Mode',
      available: Boolean(qemuProbe?.installedOnThisHost && hostOs === 'linux'),
      authorized: authorizedEngines.has('qemu_user'),
      executablePath: qemuProbe?.detectedBinaryPath ?? undefined,
      supportedHostOs: ['linux'],
      supportedHostArch: ['x86_64', 'arm64', 'riscv64'],
      supportedGuestTargets: [
        { os: 'linux', cpuArch: 'arm64', abi: 'linux-gnu-aapcs64' },
        { os: 'linux', cpuArch: 'arm32', abi: 'linux-gnu-armhf' },
        { os: 'linux', cpuArch: 'x86_64', abi: 'linux-gnu-sysv-amd64' },
        { os: 'linux', cpuArch: 'riscv64' },
      ],
      estimatedOverhead: 'high',
      memoryOverheadMb: 160,
      notes: qemuProbe?.limitationNote || 'QEMU user-mode cross-architecture translator on Linux.',
    },
    {
      engineId: 'rosetta2',
      name: 'Apple Rosetta 2',
      available: rosettaAvailable,
      authorized: authorizedEngines.has('rosetta2'),
      supportedHostOs: ['macos'],
      supportedHostArch: ['arm64'],
      supportedGuestTargets: [{ os: 'macos', cpuArch: 'x86_64', abi: 'darwin-macho-x86_64' }],
      estimatedOverhead: 'low',
      memoryOverheadMb: 48,
      notes: rosettaAvailable
        ? 'Rosetta 2 detected on Apple Silicon macOS.'
        : 'Only available on Apple Silicon (arm64) macOS hosts with Rosetta 2 installed.',
    },
    {
      engineId: 'windows_prism',
      name: 'Windows ARM64 x64 Translation (Prism)',
      available: prismAvailable,
      authorized: authorizedEngines.has('windows_prism'),
      supportedHostOs: ['windows'],
      supportedHostArch: ['arm64'],
      supportedGuestTargets: [
        { os: 'windows', cpuArch: 'x86_64', abi: 'win64-msvc-x64' },
        { os: 'windows', cpuArch: 'x86', abi: 'win32-msvc-x86' },
      ],
      estimatedOverhead: 'moderate',
      memoryOverheadMb: 80,
      notes: prismAvailable
        ? 'Native Windows ARM64 x64/x86 binary translation layer.'
        : 'Only available on Windows ARM64 hosts.',
    },
  ];

  return engines;
}

/**
 * Phase 2 — Real structured architecture identification engine.
 * Reuses SoSC's live CPU feature probe & translation engine probe, and explicitly
 * separates CPU ISA from Operating System, libc, and ABI/calling convention.
 */
export function detectHostArchitectureProfile(
  authorizedEngines?: Set<string>
): UmadeArchitectureProfile {
  const cpuProbe = inspectHostCpuFeatures();
  const cpuArch = mapNodeArchToUmade(process.arch);
  const hostOs = mapPlatformToUmadeOs(process.platform);

  let osName: string = process.platform;
  let osVersion = os.release();
  let libc: UmadeArchitectureProfile['libc'] = 'unknown';
  let libcVersion: string | undefined;

  if (hostOs === 'linux') {
    const info = readLinuxOsRelease();
    osName = info.name;
    osVersion = info.version;
    const libcInfo = detectLinuxLibc();
    libc = libcInfo.libc;
    libcVersion = libcInfo.version;
  } else if (hostOs === 'macos') {
    osName = 'macOS';
    osVersion = os.release();
    libc = 'libsystem';
  } else if (hostOs === 'windows') {
    osName = 'Windows';
    osVersion = os.release();
    libc = 'msvcrt';
  } else if (hostOs === 'android') {
    osName = 'Android';
    osVersion = os.release();
    libc = 'bionic';
  }

  const { abi, callingConvention } = resolveAbiAndCallingConvention(hostOs, cpuArch, libc);
  const isRootOrAdmin = typeof process.getuid === 'function' ? process.getuid() === 0 : false;
  const isContainerized = detectContainerized();

  const availableDependencies: string[] = [
    `node:${process.versions.node}`,
    `os:${hostOs}`,
    `abi:${abi}`,
  ];
  if (libc && libc !== 'unknown') {
    availableDependencies.push(libcVersion ? `${libc}:${libcVersion}` : libc);
  }
  if (process.versions.openssl) {
    availableDependencies.push(`openssl:${process.versions.openssl}`);
  }

  const restrictionsNotes: string[] = [
    'Unauthorised privilege elevation is strictly prohibited by UMADE fail-closed policy.',
    'Automatic installation of privileged drivers or system translation layers is disabled.',
  ];
  if (isContainerized) {
    restrictionsNotes.push('Containerized userspace detected (restricted kernel/privileged capabilities).');
  }
  if (!isRootOrAdmin) {
    restrictionsNotes.push('Running as unprivileged operator process.');
  }

  return {
    profileId: `host:${os.hostname()}:${hostOs}:${cpuArch}:${abi}`,
    detectedAt: new Date().toISOString(),
    hostname: os.hostname(),
    cpuArch,
    endianness: os.endianness(),
    wordSizeBits: cpuArch === 'arm32' || cpuArch === 'x86' ? 32 : 64,
    os: hostOs,
    osName,
    osVersion,
    kernelVersion: os.release(),
    abi,
    callingConvention,
    libc,
    libcVersion,
    runtimeEnvironment: {
      runtime: 'node',
      version: process.versions.node,
      v8Version: process.versions.v8,
      opensslVersion: process.versions.openssl,
      isContainerized,
    },
    instructionSetCapabilities: cpuProbe.detectedIsaExtensions,
    nativeExecutionSupported: cpuArch !== 'unknown' && hostOs !== 'unknown' && abi !== 'unknown',
    availableDependencies,
    translationEngines: probeUmadeTranslationEngines(hostOs, cpuArch, authorizedEngines),
    restrictions: {
      isRootOrAdmin,
      privilegeElevationAllowed: false,
      autoPrivilegedInstallAllowed: false,
      notes: restrictionsNotes,
    },
    hardwareValidation: 'VERIFIED_ON_HOST',
  };
}

/**
 * Compares numeric dot-separated OS version strings (e.g. "10.0.22000" >= "10.0.19041", "26" >= "26").
 */
export function compareVersionStrings(actual: string, minimum: string): number {
  const parse = (v: string): number[] => {
    const clean = v.replace(/[^0-9.]/g, '');
    if (!clean) return [0];
    return clean.split('.').map((n) => Number.parseInt(n, 10) || 0);
  };
  const a = parse(actual);
  const b = parse(minimum);
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const av = a[i] ?? 0;
    const bv = b[i] ?? 0;
    if (av !== bv) return av > bv ? 1 : -1;
  }
  return 0;
}
