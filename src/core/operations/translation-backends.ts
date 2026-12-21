import {
  GenericCapabilityOperationDef,
  ManufacturerImplementationDef,
  ResolvedCompatibilityProfile,
  SelectedTranslationBackendPlan,
  TranslationBackendDescriptor,
  TranslationBackendId,
  TranslationDomain,
} from './types.js';
import { resolveOperationDomains } from './ssa-ir.js';

const BUILTIN_BACKENDS: TranslationBackendDescriptor[] = [
  {
    backendId: 'native-direct-forward',
    name: 'Native Direct Forwarding & Thunk Bridge',
    inspiration: 'Combined',
    compilationStrategy: 'native_forward',
    supportedDomains: ['application_api', 'os_syscall', 'native_abi_thunk'],
    supportedArchs: ['x64', 'arm64', 'arm32', 'riscv64', 'loongarch64', 'any'],
    supportsMixedPathways: true,
    supportsCaching: true,
    priorityRank: 1,
    description:
      'Prefers verified native host APIs, USIC connectors, and typed guest-to-host bridges (Box64 wrappedlibs + FEX ThunkLibs principle) with zero unnecessary emulation overhead.',
  },
  {
    backendId: 'protocol-frame-translator',
    name: 'Domain-Isolated UPF Protocol Frame Translator',
    inspiration: 'SoSC-Original',
    compilationStrategy: 'domain_protocol_codec',
    supportedDomains: ['industrial_protocol', 'comm_protocol', 'hardware_interface'],
    supportedArchs: ['x64', 'arm64', 'arm32', 'riscv64', 'loongarch64', 'any'],
    supportsMixedPathways: true,
    supportsCaching: true,
    priorityRank: 2,
    description:
      'Translates generic device/industrial intents into deterministic UPF wire frames (Modbus TCP, OPC-UA, CAN, APDU) while keeping protocol semantics strictly separate from CPU ISA translation.',
  },
  {
    backendId: 'dynamic-block-recompiler',
    name: 'Dynamic Block Recompiler (Dynablock Cache Strategy)',
    inspiration: 'Box64',
    compilationStrategy: 'dynamic_cached_block',
    supportedDomains: [
      'cpu_isa',
      'os_syscall',
      'application_api',
      'native_abi_thunk',
      'device_command',
      'comm_protocol',
      'industrial_protocol',
      'privileged_interface',
    ],
    supportedArchs: ['x64', 'arm64', 'riscv64', 'loongarch64', 'any'],
    supportsMixedPathways: true,
    supportsCaching: true,
    priorityRank: 3,
    description:
      'Box64 Dynarec-inspired hot-path dynamic block translator for repeated routine executions with bounded LRU caching and revocation-driven invalidation.',
  },
  {
    backendId: 'static-ssa-compiler',
    name: 'Static Ahead-of-Time SSA Compiler Backend',
    inspiration: 'FEX-Emu',
    compilationStrategy: 'static_ahead_of_time',
    supportedDomains: [
      'cpu_isa',
      'os_syscall',
      'application_api',
      'native_abi_thunk',
      'device_command',
      'comm_protocol',
      'hardware_interface',
      'industrial_protocol',
      'privileged_interface',
    ],
    supportedArchs: ['x64', 'arm64', 'arm32', 'riscv64', 'loongarch64', 'any'],
    supportsMixedPathways: true,
    supportsCaching: true,
    priorityRank: 4,
    description:
      'FEXCore-inspired ahead-of-time compiler lowering validated, optimized UOIC-SSA graphs into deterministic target instruction sequences across all 9 domains.',
  },
  {
    backendId: 'safe-interpreter-fallback',
    name: 'Deterministic Safe Interpreter Fallback',
    inspiration: 'Box64',
    compilationStrategy: 'interpreted_fallback',
    supportedDomains: [
      'cpu_isa',
      'os_syscall',
      'application_api',
      'native_abi_thunk',
      'device_command',
      'comm_protocol',
      'hardware_interface',
      'industrial_protocol',
      'privileged_interface',
    ],
    supportedArchs: ['x64', 'arm64', 'arm32', 'riscv64', 'loongarch64', 'any'],
    supportsMixedPathways: false,
    supportsCaching: false,
    priorityRank: 5,
    description:
      'Box64 x64run-inspired step-by-step deterministic interpreter used when dynamic caching is disabled or a backend reports an edge-case incompatibility. Strictly non-escalating and fail-closed.',
  },
];

/**
 * Pluggable Multi-Domain Translation Backend Registry.
 * Selects the optimal execution strategy per operation, target capability, mode, and compatibility profile.
 * Never hard-codes a single translator and prefers verified native execution over emulation.
 */
export class TranslationBackendRegistry {
  private readonly backends = new Map<TranslationBackendId, TranslationBackendDescriptor>();

  constructor() {
    for (const b of BUILTIN_BACKENDS) {
      this.backends.set(b.backendId, { ...b });
    }
  }

  listBackends(): TranslationBackendDescriptor[] {
    return Array.from(this.backends.values()).sort((a, b) => a.priorityRank - b.priorityRank);
  }

  getBackend(backendId: TranslationBackendId): TranslationBackendDescriptor | undefined {
    return this.backends.get(backendId);
  }

  registerCustomBackend(descriptor: TranslationBackendDescriptor): void {
    this.backends.set(descriptor.backendId, { ...descriptor });
  }

  selectBackendPlan(params: {
    genericOp: GenericCapabilityOperationDef;
    selectedImpl?: ManufacturerImplementationDef;
    mode: 'single_action' | 'autonomous_routine';
    profile: ResolvedCompatibilityProfile;
    explicitOverride?: TranslationBackendId | 'auto';
  }): SelectedTranslationBackendPlan {
    const { primaryDomain } = resolveOperationDomains(params.genericOp, params.selectedImpl);
    const method = params.selectedImpl?.executionMethod ?? 'local_host_inspector';
    const evaluated: SelectedTranslationBackendPlan['candidateBackendsEvaluated'] = [];

    const isNativeForwardEligible =
      method === 'local_host_inspector' || method === 'usic_bus_operation';
    const isProtocolTranslatorEligible =
      method === 'upf_protocol_frame' ||
      primaryDomain === 'industrial_protocol' ||
      primaryDomain === 'comm_protocol';

    for (const b of this.listBackends()) {
      let eligible = b.supportedDomains.includes(primaryDomain);
      let reason = eligible
        ? `Supports domain "${primaryDomain}".`
        : `Domain "${primaryDomain}" outside backend boundary.`;

      if (b.backendId === 'native-direct-forward' && !isNativeForwardEligible) {
        eligible = false;
        reason = `Execution method "${method}" requires protocol or privileged translation rather than direct native forwarding.`;
      }
      if (b.backendId === 'protocol-frame-translator' && !isProtocolTranslatorEligible) {
        eligible = false;
        reason = `Operation does not target UPF industrial/communication protocol framing.`;
      }
      if (b.backendId === 'dynamic-block-recompiler' && !params.profile.enableDynablockCache) {
        eligible = false;
        reason = `Disabled by compatibility profile "${params.profile.resolvedProfileId}" (enableDynablockCache=false).`;
      }
      if (b.backendId === 'safe-interpreter-fallback' && !params.profile.allowInterpreterFallback) {
        eligible = false;
        reason = `Disabled by compatibility profile "${params.profile.resolvedProfileId}" (allowInterpreterFallback=false).`;
      }

      evaluated.push({ backendId: b.backendId, eligible, reason });
    }

    const isEligible = (id: TranslationBackendId) =>
      evaluated.find((e) => e.backendId === id)?.eligible === true;

    const requested =
      params.explicitOverride && params.explicitOverride !== 'auto'
        ? params.explicitOverride
        : params.profile.preferredBackend !== 'auto'
          ? params.profile.preferredBackend
          : undefined;

    let selectedBackendId: TranslationBackendId = 'static-ssa-compiler';
    let selectionReason = '';

    if (requested && isEligible(requested)) {
      selectedBackendId = requested;
      selectionReason = `Selected explicitly via ${params.explicitOverride && params.explicitOverride !== 'auto' ? 'request override' : `compatibility profile "${params.profile.resolvedProfileId}"`}.`;
    } else if (isProtocolTranslatorEligible && isEligible('protocol-frame-translator')) {
      selectedBackendId = 'protocol-frame-translator';
      selectionReason = `Industrial/communication domain "${primaryDomain}" routed to UPF protocol-frame-translator (mixed with native SHA-256 verification).`;
    } else if (
      params.profile.preferNativeForwarding &&
      isNativeForwardEligible &&
      isEligible('native-direct-forward')
    ) {
      selectedBackendId = 'native-direct-forward';
      selectionReason = `Verified native host/USIC pathway available; preferred native-direct-forward over unnecessary translation.`;
    } else if (
      params.mode === 'autonomous_routine' &&
      params.profile.enableDynablockCache &&
      isEligible('dynamic-block-recompiler')
    ) {
      selectedBackendId = 'dynamic-block-recompiler';
      selectionReason = `Mode B autonomous routine benefits from Box64-style cached dynamic block reuse.`;
    } else if (isEligible('static-ssa-compiler')) {
      selectedBackendId = 'static-ssa-compiler';
      selectionReason = `FEX-style ahead-of-time validated SSA compilation selected for domain "${primaryDomain}".`;
    } else if (isEligible('safe-interpreter-fallback')) {
      selectedBackendId = 'safe-interpreter-fallback';
      selectionReason = `Fell back to deterministic safe-interpreter-fallback.`;
    }

    // Build explicit mixed-pathway execution stages
    const mixedPathwayStages = buildMixedPathwayStages({
      selectedBackendId,
      primaryDomain,
      method,
      implId: params.selectedImpl?.implementationId ?? params.genericOp.operationKey,
    });

    const hasNativeStage = mixedPathwayStages.some((s) => s.pathway === 'native_forwarded');
    const hasTranslatedStage = mixedPathwayStages.some((s) => s.pathway === 'translated');
    const executionPathwayMode: SelectedTranslationBackendPlan['executionPathwayMode'] =
      selectedBackendId === 'safe-interpreter-fallback'
        ? 'interpreted_fallback'
        : hasNativeStage && hasTranslatedStage
          ? 'mixed_native_and_translated'
          : hasNativeStage
            ? 'native_forwarded'
            : 'translated';

    const fallbackBackendId: TranslationBackendId | undefined =
      selectedBackendId !== 'safe-interpreter-fallback' && isEligible('safe-interpreter-fallback')
        ? 'safe-interpreter-fallback'
        : selectedBackendId !== 'static-ssa-compiler' && isEligible('static-ssa-compiler')
          ? 'static-ssa-compiler'
          : undefined;

    return {
      selectedBackendId,
      selectionReason,
      executionPathwayMode,
      mixedPathwayStages,
      fallbackBackendId,
      candidateBackendsEvaluated: evaluated,
    };
  }
}

function buildMixedPathwayStages(params: {
  selectedBackendId: TranslationBackendId;
  primaryDomain: TranslationDomain;
  method: string;
  implId: string;
}): SelectedTranslationBackendPlan['mixedPathwayStages'] {
  const isInterpreted = params.selectedBackendId === 'safe-interpreter-fallback';
  const dispatchPathway: 'native_forwarded' | 'translated' | 'interpreted' = isInterpreted
    ? 'interpreted'
    : params.selectedBackendId === 'native-direct-forward'
      ? 'native_forwarded'
      : 'translated';

  const stages: SelectedTranslationBackendPlan['mixedPathwayStages'] = [
    {
      stageId: 'stage_authority_and_ural',
      domain: 'privileged_interface',
      pathway: 'native_forwarded',
      bridgeOrSubsystem: 'SDIM + DACP + SecurityEngine + URAL',
    },
    {
      stageId: 'stage_primary_execution',
      domain: params.primaryDomain,
      pathway: dispatchPathway,
      bridgeOrSubsystem:
        params.method === 'upf_protocol_frame'
          ? `UPF (${params.implId})`
          : params.method === 'usic_bus_operation'
            ? `CentralApplicationBrain -> USIC (${params.implId})`
            : params.method === 'local_host_inspector'
              ? `bridge.os.host_telemetry_native (${params.implId})`
              : `PrivilegeExecutionRouter (${params.implId})`,
    },
    {
      stageId: 'stage_integrity_verification',
      domain: 'native_abi_thunk',
      pathway: isInterpreted ? 'interpreted' : 'native_forwarded',
      bridgeOrSubsystem: 'bridge.crypto.sha256_native',
    },
  ];

  return stages;
}
