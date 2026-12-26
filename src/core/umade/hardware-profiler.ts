import fs from 'node:fs';
import os from 'node:os';

export type AcceleratorKind = 'gpu_nvidia' | 'gpu_amd' | 'gpu_intel' | 'gpu_apple' | 'npu' | 'dsp' | 'none';

export interface VerifiedHardwareAccelerator {
  kind: AcceleratorKind;
  name: string;
  vendor: string;
  verificationSource: string;
  verifiedPresent: boolean;
}

export interface HeterogeneousHardwareProfile {
  profiledAt: string;
  hostname: string;
  cpuModel: string;
  cpuCores: number;
  totalMemoryMb: number;
  freeMemoryMb: number;
  memoryUtilizationPct: number;
  loadAverage1m: number;
  accelerators: VerifiedHardwareAccelerator[];
  hasDedicatedGpu: boolean;
  hasNpuOrDsp: boolean;
  honestyNote: string;
}

function safeExists(targetPath: string): boolean {
  try {
    return fs.existsSync(targetPath);
  } catch {
    return false;
  }
}

function safeReaddir(targetPath: string): string[] {
  try {
    return fs.readdirSync(targetPath);
  } catch {
    return [];
  }
}

function safeReadText(targetPath: string): string {
  try {
    return fs.readFileSync(targetPath, 'utf8').trim();
  } catch {
    return '';
  }
}

/**
 * Probes real local host hardware resources and verifies accelerators strictly
 * from OS device nodes / sysfs / platform facts (never fabricates GPUs or NPUs).
 */
export function probeHeterogeneousHardware(): HeterogeneousHardwareProfile {
  const cpus = os.cpus();
  const totalMb = Math.round(os.totalmem() / (1024 * 1024));
  const freeMb = Math.round(os.freemem() / (1024 * 1024));
  const memPct = totalMb > 0 ? Math.round(((totalMb - freeMb) / totalMb) * 1000) / 10 : 0;
  const load1m = Math.round((os.loadavg()[0] ?? 0) * 100) / 100;

  const accelerators: VerifiedHardwareAccelerator[] = [];

  if (process.platform === 'linux') {
    // 1. NVIDIA CUDA device nodes
    if (safeExists('/dev/nvidia0') || safeExists('/dev/nvidiactl')) {
      accelerators.push({
        kind: 'gpu_nvidia',
        name: 'NVIDIA GPU (/dev/nvidia0)',
        vendor: 'NVIDIA',
        verificationSource: '/dev/nvidia*',
        verifiedPresent: true,
      });
    }

    // 2. Linux DRM render/card sysfs inspection (AMD / Intel / NVIDIA)
    const drmEntries = safeReaddir('/sys/class/drm').filter((e) => /^card\d+$/.test(e));
    for (const card of drmEntries) {
      const vendorId = safeReadText(`/sys/class/drm/${card}/device/vendor`).toLowerCase();
      if (vendorId === '0x1002') {
        accelerators.push({
          kind: 'gpu_amd',
          name: `AMD GPU (${card})`,
          vendor: 'AMD',
          verificationSource: `/sys/class/drm/${card}/device/vendor`,
          verifiedPresent: true,
        });
      } else if (vendorId === '0x8086') {
        accelerators.push({
          kind: 'gpu_intel',
          name: `Intel GPU (${card})`,
          vendor: 'Intel',
          verificationSource: `/sys/class/drm/${card}/device/vendor`,
          verifiedPresent: true,
        });
      } else if (vendorId === '0x10de' && !accelerators.some((a) => a.kind === 'gpu_nvidia')) {
        accelerators.push({
          kind: 'gpu_nvidia',
          name: `NVIDIA GPU (${card})`,
          vendor: 'NVIDIA',
          verificationSource: `/sys/class/drm/${card}/device/vendor`,
          verifiedPresent: true,
        });
      }
    }

    // 3. Dedicated NPU / AI accelerator Linux accel nodes (/dev/accel/* or /dev/apex_0)
    const accelEntries = safeReaddir('/dev/accel');
    for (const node of accelEntries) {
      accelerators.push({
        kind: 'npu',
        name: `Linux Accel Device (/dev/accel/${node})`,
        vendor: 'Hardware NPU',
        verificationSource: `/dev/accel/${node}`,
        verifiedPresent: true,
      });
    }
    if (safeExists('/dev/apex_0')) {
      accelerators.push({
        kind: 'npu',
        name: 'Edge TPU / Apex Accelerator (/dev/apex_0)',
        vendor: 'Google/Coral',
        verificationSource: '/dev/apex_0',
        verifiedPresent: true,
      });
    }
  } else if (process.platform === 'darwin' && process.arch === 'arm64') {
    accelerators.push({
      kind: 'gpu_apple',
      name: 'Apple Silicon Unified GPU',
      vendor: 'Apple',
      verificationSource: 'darwin/arm64',
      verifiedPresent: true,
    });
    accelerators.push({
      kind: 'npu',
      name: 'Apple Neural Engine',
      vendor: 'Apple',
      verificationSource: 'darwin/arm64',
      verifiedPresent: true,
    });
  }

  return {
    profiledAt: new Date().toISOString(),
    hostname: os.hostname(),
    cpuModel: cpus[0]?.model ?? `${os.platform()}-${os.arch()}`,
    cpuCores: cpus.length,
    totalMemoryMb: totalMb,
    freeMemoryMb: freeMb,
    memoryUtilizationPct: memPct,
    loadAverage1m: load1m,
    accelerators,
    hasDedicatedGpu: accelerators.some((a) => a.kind.startsWith('gpu_')),
    hasNpuOrDsp: accelerators.some((a) => a.kind === 'npu' || a.kind === 'dsp'),
    honestyNote:
      accelerators.length > 0
        ? `Verified ${accelerators.length} hardware accelerator(s) via host OS interfaces.`
        : 'No dedicated GPU/NPU/DSP exposed in this runtime environment (CPU-only verified).',
  };
}
