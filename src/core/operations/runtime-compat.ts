import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import {
  CachedTranslationBlock,
  CompatibilityProfileRule,
  CompatibilityProfileScope,
  HostCpuFeatureReport,
  NativeBridgeDescriptor,
  ResolvedCompatibilityProfile,
  SupportedCpuArch,
  TranslationBackendId,
  TranslationCacheStats,
  UoicCompiledIR,
} from './types.js';

const COMPAT_PROFILES_NS = 'sosc_compat_profiles';

export function mapNodeArchToSupported(rawArch: string): SupportedCpuArch {
  if (rawArch === 'x64') return 'x64';
  if (rawArch === 'arm64') return 'arm64';
  if (rawArch === 'arm') return 'arm32';
  if (rawArch === 'riscv64') return 'riscv64';
  if (rawArch === 'loong64') return 'loongarch64';
  return 'any';
}

/**
 * Live Host CPU & ISA Extension Inspector (FEX HostFeatures + Box64 multi-arch adaptation).
 * Reads actual OS and /proc/cpuinfo flags on Linux without fabricating unavailable extensions.
 */
export function inspectHostCpuFeatures(): HostCpuFeatureReport {
  const rawNodeArch = process.arch;
  const hostArch = mapNodeArchToSupported(rawNodeArch);
  const cpus = os.cpus();
  const cpuModel = cpus[0]?.model?.trim() || `${rawNodeArch} CPU`;
  const logicalCoreCount = cpus.length;

  let probedFromProcCpuinfo = false;
  const extensions = new Set<string>();

  if (process.platform === 'linux') {
    try {
      const cpuinfo = fs.readFileSync('/proc/cpuinfo', 'utf8');
      probedFromProcCpuinfo = true;
      const lines = cpuinfo.split('\n');
      for (const line of lines) {
        const match = /^(flags|Features|isa)\s*:\s*(.+)$/i.exec(line.trim());
        if (match && match[2]) {
          for (const token of match[2].trim().split(/\s+/)) {
            if (token) extensions.add(token.toLowerCase());
          }
          break; // First CPU stanza suffices for baseline ISA flags
        }
      }
    } catch {
      probedFromProcCpuinfo = false;
    }
  }

  const detectedList = Array.from(extensions).sort();
  let vectorWidthBits = 128;
  if (extensions.has('avx512f')) vectorWidthBits = 512;
  else if (extensions.has('avx2') || extensions.has('avx') || extensions.has('sve') || extensions.has('lasx'))
    vectorWidthBits = 256;
  else if (extensions.has('sse2') || extensions.has('asimd') || extensions.has('neon') || extensions.has('lsx') || extensions.has('v'))
    vectorWidthBits = 128;

  const hasHardwareCryptoAccel =
    extensions.has('aes') ||
    extensions.has('sha_ni') ||
    extensions.has('sha2') ||
    extensions.has('pmull') ||
    extensions.has('zknh');

  const supportedTargetDescriptors: HostCpuFeatureReport['supportedTargetDescriptors'] = [
    {
      arch: 'x64',
      isLiveHostArch: hostArch === 'x64',
      nativeExecutionVerifiedOnThisHost: hostArch === 'x64',
      requiredExtensionsForAccel: ['sse4_2', 'avx2', 'aes', 'sha_ni'],
      adaptationNote:
        hostArch === 'x64'
          ? 'Live host architecture; native forwarding, crypto SHA-256, and host inspectors execute directly.'
          : 'Cross-architecture target descriptor; requires x86_64 host or authorised cross-node peer.',
    },
    {
      arch: 'arm64',
      isLiveHostArch: hostArch === 'arm64',
      nativeExecutionVerifiedOnThisHost: hostArch === 'arm64',
      requiredExtensionsForAccel: ['asimd', 'atomics', 'aes', 'sha2', 'sve'],
      adaptationNote:
        hostArch === 'arm64'
          ? 'Live ARM64 host architecture; AArch64 native forwarding and atomic instructions verified on host.'
          : 'FEX-Emu / Box64 ARM64 adaptation profile ready; physical ARM64 native execution requires an ARM64 node or Android device.',
    },
    {
      arch: 'riscv64',
      isLiveHostArch: hostArch === 'riscv64',
      nativeExecutionVerifiedOnThisHost: hostArch === 'riscv64',
      requiredExtensionsForAccel: ['rv64gc', 'v', 'zba', 'zbb'],
      adaptationNote:
        hostArch === 'riscv64'
          ? 'Live RISC-V 64 host architecture.'
          : 'Box64 RV64-inspired descriptor; physical RISC-V execution requires a RISC-V 64 hardware node.',
    },
    {
      arch: 'loongarch64',
      isLiveHostArch: hostArch === 'loongarch64',
      nativeExecutionVerifiedOnThisHost: hostArch === 'loongarch64',
      requiredExtensionsForAccel: ['lsx', 'lasx'],
      adaptationNote:
        hostArch === 'loongarch64'
          ? 'Live LoongArch 64 host architecture.'
          : 'Box64 LA64-inspired descriptor; physical LoongArch execution requires a LoongArch64 hardware node.',
    },
  ];

  return {
    inspectedAt: new Date().toISOString(),
    hostArch,
    rawNodeArch,
    hostPlatform: process.platform,
    logicalCoreCount,
    cpuModel,
    detectedIsaExtensions: detectedList,
    vectorWidthBits,
    hasHardwareCryptoAccel,
    probedFromProcCpuinfo,
    supportedTargetDescriptors,
  };
}

/**
 * Box64 dynablock.c-inspired Compiled Translation Cache.
 * Bounded LRU cache with memory budgeting and fail-closed invalidation on revocation,
 * device disconnection, or compatibility profile mutation.
 */
export class TranslationBlockCache {
  private readonly entries = new Map<string, CachedTranslationBlock>();
  private enabled = true;
  private maxEntries: number;
  private maxMemoryBytes: number;
  private hits = 0;
  private misses = 0;
  private evictions = 0;
  private invalidations = 0;
  private lastInvalidationReason?: string;
  private lastInvalidationAt?: string;

  constructor(opts?: { maxEntries?: number; maxMemoryBytes?: number }) {
    this.maxEntries = Math.max(16, opts?.maxEntries ?? 256);
    this.maxMemoryBytes = Math.max(256 * 1024, opts?.maxMemoryBytes ?? 16 * 1024 * 1024);
  }

  static computeBlockKey(params: {
    operationKey: string;
    implementationId: string;
    backendId: TranslationBackendId;
    targetArch: SupportedCpuArch;
    targetDeviceId?: string;
    targetSystemId?: string;
    profileId: string;
    profileVersionHash: string;
    actorId: string;
    parameters: Record<string, unknown>;
  }): string {
    const canonical = JSON.stringify({
      op: params.operationKey,
      impl: params.implementationId,
      backend: params.backendId,
      arch: params.targetArch,
      dev: params.targetDeviceId ?? '',
      sys: params.targetSystemId ?? '',
      profile: params.profileId,
      pHash: params.profileVersionHash,
      actor: params.actorId,
      params: params.parameters,
    });
    return `blk_${crypto.createHash('sha256').update(canonical).digest('hex').slice(0, 24)}`;
  }

  get(blockKey: string): CachedTranslationBlock | undefined {
    if (!this.enabled) {
      this.misses++;
      return undefined;
    }
    const found = this.entries.get(blockKey);
    if (!found) {
      this.misses++;
      return undefined;
    }
    // LRU touch: re-insert at tail
    this.entries.delete(blockKey);
    found.hitCount++;
    found.lastUsedAt = new Date().toISOString();
    this.entries.set(blockKey, found);
    this.hits++;
    return found;
  }

  put(params: {
    blockKey: string;
    ir: UoicCompiledIR;
    backendId: TranslationBackendId;
    profileId: string;
    profileVersion: number;
    authScopeHash: string;
  }): CachedTranslationBlock {
    const serializedLen = Buffer.byteLength(JSON.stringify(params.ir), 'utf8');
    const now = new Date().toISOString();
    const record: CachedTranslationBlock = {
      blockKey: params.blockKey,
      operationKey: params.ir.genericOperation.operationKey,
      implementationId: params.ir.selectedImplementation?.implementationId ?? 'unresolved',
      backendId: params.backendId,
      targetArch: params.ir.selectedTarget.cpuArch,
      profileId: params.profileId,
      profileVersion: params.profileVersion,
      authScopeHash: params.authScopeHash,
      compiledAt: params.ir.compiledAt,
      lastUsedAt: now,
      hitCount: 0,
      estimatedBytes: serializedLen,
      ir: params.ir,
    };

    if (this.entries.has(params.blockKey)) {
      this.entries.delete(params.blockKey);
    }
    this.entries.set(params.blockKey, record);
    this.enforceBounds();
    return record;
  }

  private currentBytes(): number {
    let total = 0;
    for (const e of this.entries.values()) total += e.estimatedBytes;
    return total;
  }

  private enforceBounds(): void {
    while (
      this.entries.size > this.maxEntries ||
      (this.entries.size > 1 && this.currentBytes() > this.maxMemoryBytes)
    ) {
      const oldestKey = this.entries.keys().next().value;
      if (!oldestKey) break;
      this.entries.delete(oldestKey);
      this.evictions++;
    }
  }

  /**
   * Fail-closed invalidation (called on SecurityEngine revocation, DACP ARR,
   * SDIM state change, device disconnect, or compatibility profile mutation).
   */
  invalidateMatching(
    predicate: (entry: CachedTranslationBlock) => boolean,
    reason: string
  ): number {
    let removed = 0;
    for (const [key, entry] of this.entries.entries()) {
      if (predicate(entry)) {
        this.entries.delete(key);
        removed++;
      }
    }
    if (removed > 0) {
      this.invalidations += removed;
      this.lastInvalidationReason = reason;
      this.lastInvalidationAt = new Date().toISOString();
    }
    return removed;
  }

  invalidateAll(reason: string): number {
    const count = this.entries.size;
    this.entries.clear();
    if (count > 0) {
      this.invalidations += count;
    }
    this.lastInvalidationReason = reason;
    this.lastInvalidationAt = new Date().toISOString();
    return count;
  }

  listBlocks(): CachedTranslationBlock[] {
    return Array.from(this.entries.values()).reverse();
  }

  getStats(): TranslationCacheStats {
    const totalLookups = this.hits + this.misses;
    return {
      enabled: this.enabled,
      entryCount: this.entries.size,
      maxEntries: this.maxEntries,
      estimatedMemoryBytes: this.currentBytes(),
      maxMemoryBytes: this.maxMemoryBytes,
      hits: this.hits,
      misses: this.misses,
      hitRate: totalLookups > 0 ? Number((this.hits / totalLookups).toFixed(4)) : 0,
      evictions: this.evictions,
      invalidations: this.invalidations,
      lastInvalidationReason: this.lastInvalidationReason,
      lastInvalidationAt: this.lastInvalidationAt,
    };
  }
}

/**
 * FEX ThunkLibs + Box64 wrappedlibs/bridge.c inspired Native Forwarding & Bridge Registry.
 * Catalogues real native host bridges alongside explicitly marked unavailable host/hardware bridges.
 */
export class NativeBridgeRegistry {
  private readonly bridges = new Map<string, NativeBridgeDescriptor>();

  constructor() {
    const isLinux = process.platform === 'linux';
    const isWindows = process.platform === 'win32';
    const initial: NativeBridgeDescriptor[] = [
      {
        bridgeId: 'bridge.crypto.sha256_native',
        name: 'Native OpenSSL / Node Crypto SHA-256 & Ed25519 Bridge',
        domain: 'native_abi_thunk',
        guestInterface: 'uoic.vector.sha256 / sdim.ed25519',
        hostTarget: 'node:crypto -> OpenSSL EVP native C ABI',
        abiBoundary: 'V8 N-API -> OpenSSL C ABI',
        callingConvention: 'platform_native_cdecl_sysv',
        availableOnLiveHost: true,
        provenanceLevel: 'physically_available',
        invocationCount: 0,
        notes: 'Always forwards cryptographic digest and Ed25519 attestation directly to native host crypto.',
      },
      {
        bridgeId: 'bridge.os.host_telemetry_native',
        name: 'Native OS Telemetry & Network Interface Bridge',
        domain: 'os_syscall',
        guestInterface: 'op.host.inspect_telemetry / op.network.inspect_interfaces',
        hostTarget: 'libuv / POSIX sysconf & getifaddrs',
        abiBoundary: 'V8 -> libuv -> OS kernel syscall',
        callingConvention: 'posix_syscall_direct',
        availableOnLiveHost: true,
        provenanceLevel: 'physically_available',
        invocationCount: 0,
        notes: 'Reads live CPU, memory, uptime, /proc/cpuinfo, and network interfaces directly from host OS.',
      },
      {
        bridgeId: 'bridge.usic.connector_forward',
        name: 'USIC Native Service & Connector Forwarding Bridge',
        domain: 'application_api',
        guestInterface: 'UOIC Layer-A generic parameters -> USIC native operation schema',
        hostTarget: 'CentralApplicationBrain -> CommunicationBus -> Registered USIC Connector',
        abiBoundary: 'UOIC-IR -> Typed JSON-RPC/USIC Contract Boundary',
        callingConvention: 'usic_async_contract',
        availableOnLiveHost: true,
        provenanceLevel: 'physically_available',
        invocationCount: 0,
        notes: 'Forwards authorized application operations directly to native USIC connectors under CAB + URAL control.',
      },
      {
        bridgeId: 'bridge.upf.protocol_codec',
        name: 'UPF Deterministic Industrial & Comms Frame Codec Bridge',
        domain: 'industrial_protocol',
        guestInterface: 'Generic PLC/fieldbus intent -> Binary Modbus TCP / OPC-UA / CAN frames',
        hostTarget: 'SoSC UniversalProtocolFabric (UPF)',
        abiBoundary: 'Structured Intent -> Big-Endian/Little-Endian Binary Wire Buffer',
        callingConvention: 'upf_frame_builder',
        availableOnLiveHost: true,
        provenanceLevel: 'physically_available',
        invocationCount: 0,
        notes: 'Builds & self-decodes binary wire frames natively; physical PLC transport requires reachable fieldbus endpoint.',
      },
      {
        bridgeId: 'bridge.android.dpm_binder',
        name: 'Android DevicePolicyManager / ADB Native Bridge',
        domain: 'privileged_interface',
        guestInterface: 'op.mobile.audit_device_policy / op.mobile.read_adb_properties',
        hostTarget: 'Android UDCA Companion Agent / ADB USB-TCP Bridge',
        abiBoundary: 'SoSC HTTP/Ed25519 -> Android Binder IPC',
        callingConvention: 'android_binder_parcel',
        availableOnLiveHost: false,
        provenanceLevel: 'declared',
        invocationCount: 0,
        notes: 'Unavailable on this Linux server container until an enrolled Android Device Owner or ADB handset connects.',
      },
      {
        bridgeId: 'bridge.windows.winusb_setupapi',
        name: 'Windows WinUSB / SetupAPI / WHQL Driver Bridge',
        domain: 'hardware_interface',
        guestInterface: 'op.windows.inspect_driver_integrity',
        hostTarget: 'WindowsHostAgent -> Win32 SetupAPI / WinUSB',
        abiBoundary: 'SoSC Agent RPC -> Win64 ABI',
        callingConvention: 'microsoft_x64_fastcall',
        availableOnLiveHost: isWindows,
        provenanceLevel: isWindows ? 'physically_available' : 'declared',
        invocationCount: 0,
        notes: isWindows
          ? 'Windows host detected; Win32 driver inspection available via WindowsHostAgent.'
          : 'Unavailable natively on Linux host; requires a connected Windows host agent.',
      },
      {
        bridgeId: 'bridge.graphics.vulkan_gl_thunk',
        name: 'Host GPU Vulkan / OpenGL Native Thunk Boundary (Reference)',
        domain: 'native_abi_thunk',
        guestInterface: 'Guest graphics API calls (FEX ThunkLibs / Box64 wrapped libvulkan)',
        hostTarget: isLinux ? 'Host libvulkan.so.1 / libGL.so.1' : 'Host Vulkan ICD',
        abiBoundary: 'Guest ABI -> Host Native ICD C ABI',
        callingConvention: 'sysv_amd64_to_host_native',
        availableOnLiveHost: false,
        provenanceLevel: 'declared',
        invocationCount: 0,
        notes: 'Architectural reference thunk descriptor; headless container has no physical GPU ICD verified.',
      },
    ];

    for (const b of initial) {
      this.bridges.set(b.bridgeId, b);
    }
  }

  listBridges(): NativeBridgeDescriptor[] {
    return Array.from(this.bridges.values());
  }

  getBridge(bridgeId: string): NativeBridgeDescriptor | undefined {
    return this.bridges.get(bridgeId);
  }

  recordInvocation(bridgeId: string): void {
    const b = this.bridges.get(bridgeId);
    if (!b) return;
    b.invocationCount++;
    b.lastInvokedAt = new Date().toISOString();
  }
}

/**
 * Box64 box64rc-inspired Hierarchical Runtime Compatibility Profile Manager.
 * Precedence (lowest to highest):
 *   1. global ('*')
 *   2. architecture ('x64', 'arm64', 'riscv64', 'loongarch64')
 *   3. target_device_or_system (deviceId or systemId)
 *   4. operation (exact operationKey)
 * Persisted cleanly via SoSC's existing StorageAdapter.
 */
export class CompatibilityProfileManager {
  private readonly rules = new Map<string, CompatibilityProfileRule>();
  private readonly storage: StorageAdapter;
  private onProfileChanged?: (profileId: string, reason: string) => void;

  constructor(storage?: StorageAdapter) {
    this.storage = storage ?? new MemoryStorageAdapter();
    this.seedDefaults();
  }

  setChangeListener(listener: (profileId: string, reason: string) => void): void {
    this.onProfileChanged = listener;
  }

  private seedDefaults(): void {
    const now = new Date().toISOString();
    const defaults: CompatibilityProfileRule[] = [
      {
        profileId: 'prof_global_default',
        name: 'Global SoSC Operational Default (*)',
        scope: 'global',
        matchPattern: '*',
        version: 1,
        updatedAt: now,
        updatedBy: 'sosc.system',
        settings: {
          preferNativeForwarding: true,
          enableDynablockCache: true,
          enableSsaOptimizations: true,
          safeFlagsMode: 'strict',
          preferredBackend: 'auto',
          allowInterpreterFallback: true,
          maxExposedCpuCores: Math.max(1, os.cpus().length),
          memoryBudgetMb: 16,
          signalRecoveryPolicy: 'fail_closed',
        },
        notes: 'Native-first forwarding with FEX SSA optimization, Box64 dynablock caching, and fail-closed safety.',
      },
      {
        profileId: 'prof_arch_arm64',
        name: 'ARM64 / AArch64 Balanced Adaptation Profile',
        scope: 'architecture',
        matchPattern: 'arm64',
        version: 1,
        updatedAt: now,
        updatedBy: 'sosc.system',
        settings: {
          preferNativeForwarding: true,
          enableDynablockCache: true,
          enableSsaOptimizations: true,
          safeFlagsMode: 'balanced',
          allowInterpreterFallback: true,
        },
        notes: 'FEX-Emu + Box64 ARM64 profile enabling native forwarding and dynablock reuse.',
      },
      {
        profileId: 'prof_arch_riscv64',
        name: 'RISC-V 64 Conservative Compatibility Profile',
        scope: 'architecture',
        matchPattern: 'riscv64',
        version: 1,
        updatedAt: now,
        updatedBy: 'sosc.system',
        settings: {
          preferNativeForwarding: true,
          enableDynablockCache: true,
          safeFlagsMode: 'strict',
          allowInterpreterFallback: true,
        },
        notes: 'Box64 RV64-inspired conservative flag safety for heterogeneous RISC-V extension sets.',
      },
      {
        profileId: 'prof_op_industrial_strict',
        name: 'Industrial PLC Strict Protocol Translation Profile',
        scope: 'operation',
        matchPattern: 'op.industrial.read_plc_registers',
        version: 1,
        updatedAt: now,
        updatedBy: 'sosc.system',
        settings: {
          preferredBackend: 'protocol-frame-translator',
          safeFlagsMode: 'strict',
          signalRecoveryPolicy: 'fail_closed',
        },
        notes: 'Enforces deterministic UPF protocol-frame-translator and fail-closed safety on industrial commands.',
      },
    ];

    for (const r of defaults) {
      this.rules.set(r.profileId, r);
    }
  }

  async hydrate(): Promise<void> {
    const saved = await this.storage.list<CompatibilityProfileRule>(COMPAT_PROFILES_NS);
    for (const rule of saved) {
      if (rule && rule.profileId) {
        this.rules.set(rule.profileId, rule);
      }
    }
  }

  listProfiles(): CompatibilityProfileRule[] {
    const scopeRank: Record<CompatibilityProfileScope, number> = {
      global: 0,
      architecture: 1,
      target_device_or_system: 2,
      operation: 3,
    };
    return Array.from(this.rules.values()).sort(
      (a, b) => scopeRank[a.scope] - scopeRank[b.scope] || a.profileId.localeCompare(b.profileId)
    );
  }

  getProfile(profileId: string): CompatibilityProfileRule | undefined {
    return this.rules.get(profileId);
  }

  async upsertProfile(input: {
    profileId?: string;
    name: string;
    scope: CompatibilityProfileScope;
    matchPattern: string;
    settings: CompatibilityProfileRule['settings'];
    updatedBy: string;
    notes?: string;
  }): Promise<CompatibilityProfileRule> {
    const id = input.profileId?.trim() || `prof_${crypto.randomBytes(5).toString('hex')}`;
    const existing = this.rules.get(id);
    const rule: CompatibilityProfileRule = {
      profileId: id,
      name: input.name.trim(),
      scope: input.scope,
      matchPattern: input.matchPattern.trim(),
      version: (existing?.version ?? 0) + 1,
      updatedAt: new Date().toISOString(),
      updatedBy: input.updatedBy,
      settings: { ...input.settings },
      notes: input.notes,
    };
    this.rules.set(id, rule);
    await this.storage.set(COMPAT_PROFILES_NS, id, rule);
    this.onProfileChanged?.(id, `Compatibility profile "${id}" (${rule.scope}:${rule.matchPattern}) updated to v${rule.version}.`);
    return rule;
  }

  async deleteProfile(profileId: string): Promise<boolean> {
    if (profileId === 'prof_global_default') {
      throw new Error('Cannot delete the built-in global default compatibility profile.');
    }
    const existed = this.rules.delete(profileId);
    if (existed) {
      await this.storage.delete(COMPAT_PROFILES_NS, profileId);
      this.onProfileChanged?.(profileId, `Compatibility profile "${profileId}" removed.`);
    }
    return existed;
  }

  resolveFor(params: {
    targetArch: SupportedCpuArch;
    targetDeviceId?: string;
    targetSystemId?: string;
    operationKey: string;
  }): ResolvedCompatibilityProfile {
    const matched: CompatibilityProfileRule[] = [];
    const all = this.listProfiles();

    for (const rule of all) {
      if (rule.scope === 'global' && rule.matchPattern === '*') {
        matched.push(rule);
      } else if (rule.scope === 'architecture' && rule.matchPattern === params.targetArch) {
        matched.push(rule);
      } else if (
        rule.scope === 'target_device_or_system' &&
        (rule.matchPattern === params.targetDeviceId || rule.matchPattern === params.targetSystemId)
      ) {
        matched.push(rule);
      } else if (rule.scope === 'operation' && rule.matchPattern === params.operationKey) {
        matched.push(rule);
      }
    }

    const merged: ResolvedCompatibilityProfile = {
      resolvedProfileId: matched[matched.length - 1]?.profileId ?? 'prof_global_default',
      versionHash: '',
      matchedRuleIds: matched.map((m) => m.profileId),
      preferNativeForwarding: true,
      enableDynablockCache: true,
      enableSsaOptimizations: true,
      safeFlagsMode: 'strict',
      preferredBackend: 'auto',
      allowInterpreterFallback: true,
      maxExposedCpuCores: Math.max(1, os.cpus().length),
      memoryBudgetMb: 16,
      signalRecoveryPolicy: 'fail_closed',
    };

    for (const rule of matched) {
      const s = rule.settings;
      if (s.preferNativeForwarding !== undefined) merged.preferNativeForwarding = s.preferNativeForwarding;
      if (s.enableDynablockCache !== undefined) merged.enableDynablockCache = s.enableDynablockCache;
      if (s.enableSsaOptimizations !== undefined) merged.enableSsaOptimizations = s.enableSsaOptimizations;
      if (s.safeFlagsMode !== undefined) merged.safeFlagsMode = s.safeFlagsMode;
      if (s.preferredBackend !== undefined) merged.preferredBackend = s.preferredBackend;
      if (s.allowInterpreterFallback !== undefined) merged.allowInterpreterFallback = s.allowInterpreterFallback;
      if (s.maxExposedCpuCores !== undefined) merged.maxExposedCpuCores = Math.max(1, Math.round(s.maxExposedCpuCores));
      if (s.memoryBudgetMb !== undefined) merged.memoryBudgetMb = Math.max(1, Math.round(s.memoryBudgetMb));
      if (s.signalRecoveryPolicy !== undefined) merged.signalRecoveryPolicy = s.signalRecoveryPolicy;
    }

    merged.versionHash = crypto
      .createHash('sha256')
      .update(
        JSON.stringify({
          matched: matched.map((m) => `${m.profileId}@${m.version}`),
          preferNativeForwarding: merged.preferNativeForwarding,
          enableDynablockCache: merged.enableDynablockCache,
          enableSsaOptimizations: merged.enableSsaOptimizations,
          safeFlagsMode: merged.safeFlagsMode,
          preferredBackend: merged.preferredBackend,
          allowInterpreterFallback: merged.allowInterpreterFallback,
        })
      )
      .digest('hex')
      .slice(0, 16);

    return merged;
  }
}

export type AdapterVerificationStatus =
  | 'declared_capability'
  | 'implemented_adapter'
  | 'simulated_functionality'
  | 'software_tested'
  | 'hardware_verified'
  | 'unavailable';

export interface RuntimeCompatibilityEngineProbe {
  engineId: 'native_host' | 'fex_emu' | 'box64' | 'qemu_user';
  displayName: string;
  targetArchitectures: SupportedCpuArch[];
  supportedHostPlatforms: NodeJS.Platform[];
  installedOnThisHost: boolean;
  detectedBinaryPath: string | null;
  verificationStatus: AdapterVerificationStatus;
  limitationNote: string;
}

function findExecutableOnPath(binaryNames: string[]): string | null {
  const pathDirs = (process.env.PATH ?? '').split(process.platform === 'win32' ? ';' : ':').filter(Boolean);
  for (const dir of pathDirs) {
    for (const bin of binaryNames) {
      const candidate = `${dir}/${bin}`;
      try {
        fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      } catch {
        // not present or not executable
      }
    }
  }
  return null;
}

/**
 * Stage 2 & Stage 11: Honest runtime binary and architecture probe for native execution
 * plus FEX, Box64, and QEMU user-mode compatibility engines.
 * Never claims an engine is available when its binary or host platform requirement is unmet.
 */
export function probeRuntimeCompatibilityEngines(): {
  inspectedAt: string;
  hostPlatform: NodeJS.Platform;
  hostArch: SupportedCpuArch;
  engines: RuntimeCompatibilityEngineProbe[];
} {
  const hostArch = mapNodeArchToSupported(process.arch);
  const fexBin = process.platform === 'linux' && hostArch === 'arm64'
    ? findExecutableOnPath(['FEXInterpreter', 'FEXLoader'])
    : null;
  const box64Bin = process.platform === 'linux' && hostArch !== 'x64'
    ? findExecutableOnPath(['box64'])
    : null;
  const qemuBin = process.platform === 'linux'
    ? findExecutableOnPath(['qemu-aarch64', 'qemu-aarch64-static', 'qemu-x86_64', 'qemu-x86_64-static', 'qemu-riscv64'])
    : null;

  return {
    inspectedAt: new Date().toISOString(),
    hostPlatform: process.platform,
    hostArch,
    engines: [
      {
        engineId: 'native_host',
        displayName: `Native Host Runtime (${process.platform}/${hostArch})`,
        targetArchitectures: [hostArch],
        supportedHostPlatforms: ['linux', 'darwin', 'win32'],
        installedOnThisHost: true,
        detectedBinaryPath: process.execPath,
        verificationStatus: 'software_tested',
        limitationNote:
          'Preferred zero-translation native pathway on this host; hardware peripherals still require attached hardware and OS permissions.',
      },
      {
        engineId: 'fex_emu',
        displayName: 'FEX-Emu x86/x86_64-on-ARM64 Compatibility Engine',
        targetArchitectures: ['x64'],
        supportedHostPlatforms: ['linux'],
        installedOnThisHost: Boolean(fexBin),
        detectedBinaryPath: fexBin,
        verificationStatus: fexBin ? 'implemented_adapter' : 'unavailable',
        limitationNote:
          hostArch !== 'arm64'
            ? `FEX-Emu requires a Linux ARM64 host (current host is ${process.platform}/${hostArch}); unavailable on this host.`
            : fexBin
              ? `Detected FEX binary at ${fexBin}; requires rootfs and authorised invocation before hardware verification.`
              : 'FEXInterpreter binary is not installed on this ARM64 Linux host.',
      },
      {
        engineId: 'box64',
        displayName: 'Box64 Multi-Arch Linux Userspace Compatibility Engine',
        targetArchitectures: ['x64'],
        supportedHostPlatforms: ['linux'],
        installedOnThisHost: Boolean(box64Bin),
        detectedBinaryPath: box64Bin,
        verificationStatus: box64Bin ? 'implemented_adapter' : 'unavailable',
        limitationNote:
          hostArch === 'x64'
            ? `Current host is already native x64; Box64 cross-ISA translation is unnecessary and unavailable on ${process.platform}/${hostArch}.`
            : box64Bin
              ? `Detected box64 binary at ${box64Bin}; translation never grants hardware capabilities or elevated permissions.`
              : `box64 binary is not installed on this ${process.platform}/${hostArch} host.`,
      },
      {
        engineId: 'qemu_user',
        displayName: 'QEMU User-Mode Cross-Architecture Translation',
        targetArchitectures: ['x64', 'arm64', 'arm32', 'riscv64'],
        supportedHostPlatforms: ['linux'],
        installedOnThisHost: Boolean(qemuBin),
        detectedBinaryPath: qemuBin,
        verificationStatus: qemuBin ? 'implemented_adapter' : 'unavailable',
        limitationNote: qemuBin
          ? `Detected QEMU user binary at ${qemuBin}; supports user-space translation only (cannot emulate missing physical hardware or kernel drivers).`
          : `No qemu-* user-mode binary found on PATH for ${process.platform}/${hostArch}; cross-ISA QEMU execution is unavailable on this host.`,
      },
    ],
  };
}

