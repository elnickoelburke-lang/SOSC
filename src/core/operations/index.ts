import type { CentralApplicationBrain } from '../brain/central-brain.js';
import type { DacpNodeEngine } from '../dacp/protocol.js';
import type { ManufacturerCapabilityRegistry } from '../discovery/ecosystem-registry.js';
import type { UniversalDeviceCapabilityRegistry } from '../discovery/udcr.js';
import type { PrivilegeExecutionRouter } from '../eac/privilege-router.js';
import type { CapabilityRegistry } from '../registry/registry.js';
import type { AdaptiveIntelligenceEngine } from '../saie/engine.js';
import type { SdimSecurityKernel } from '../sdim/engine.js';
import type { SecurityEngine } from '../security/engine.js';
import type { StorageAdapter } from '../storage/storage.js';
import type { ResourceArbitrator } from '../udca/arbitrator.js';
import type { UniversalNodeIdentityManager } from '../udca/identity.js';
import type { UniversalProtocolFabric } from '../upf/fabric.js';
import type { WindowsHostAgentManager } from '../windows/windows-host-agent.js';
import { AutonomousRoutineEngine } from './are-engine.js';
import { UniversalOperationCatalogue } from './catalogue.js';
import {
  ARE_SPEC_VERSION,
  UECL_SPEC_VERSION,
  UOIC_IR_VERSION,
} from './types.js';
import { UniversalExecutionCompatibilityLayer } from './uecl-layer.js';
import { UniversalOperationCompiler } from './uoic-compiler.js';

export * from './types.js';
export { UniversalOperationCatalogue } from './catalogue.js';
export { UniversalOperationCompiler } from './uoic-compiler.js';
export { UniversalExecutionCompatibilityLayer } from './uecl-layer.js';
export { AutonomousRoutineEngine, type CreateRoutineRequest } from './are-engine.js';

export interface ConsolidationAuditEntry {
  responsibility: string;
  existingSourceFiles: string[];
  existingStatus: 'implemented' | 'partial' | 'architectural_gap';
  consolidationDecision: 'preserve_and_delegate' | 'extend_and_unify' | 'new_cohesive_component';
  implementationDetails: string;
}

/**
 * Source-code-backed Phase 1 Audit & Architectural Consolidation Map.
 * Guarantees zero duplicate registries, zero competing Central Brains, and
 * strict delegation to existing UDCA, URAL, SDIM, SAIE, UPF, UDCR, MHCR, and EAC subsystems.
 */
export const CONSOLIDATION_AUDIT_MAP: ConsolidationAuditEntry[] = [
  {
    responsibility: 'Universal Capability Definitions & Registries (USIC + UDCR + MHCR)',
    existingSourceFiles: [
      'src/core/registry/registry.ts',
      'src/core/discovery/udcr.ts',
      'src/core/discovery/ecosystem-registry.ts',
    ],
    existingStatus: 'partial',
    consolidationDecision: 'extend_and_unify',
    implementationDetails:
      'Preserves CapabilityRegistry, UDCR, and MHCR intact. Adds UniversalOperationCatalogue (Layer A device-agnostic operations + Layer B manufacturer implementations) evaluated live against those registries.',
  },
  {
    responsibility: 'Device Discovery, Manufacturer, Model, Firmware & Architecture Detection',
    existingSourceFiles: [
      'src/core/discovery/udcr.ts',
      'src/core/discovery/ecosystem-registry.ts',
      'src/core/windows/windows-host-agent.ts',
      'android-agent/app/src/main/java/org/sosc/udca/agent/HardwareCapabilityInspector.kt',
    ],
    existingStatus: 'implemented',
    consolidationDecision: 'preserve_and_delegate',
    implementationDetails:
      'UECL inspectTargetEnvironment() reads directly from UDCR, WindowsHostAgentManager, PrivilegeExecutionRouter, and live node:os rather than duplicating discovery.',
  },
  {
    responsibility: 'OS & Platform Compatibility + Privilege Pathway Routing',
    existingSourceFiles: [
      'src/core/eac/privilege-router.ts',
      'src/core/eac/engine.ts',
    ],
    existingStatus: 'implemented',
    consolidationDecision: 'preserve_and_delegate',
    implementationDetails:
      'UECL maps PrivilegeExecutionRouter verified Linux/Android pathways into progressive integration tiers 1–5 while strictly preserving non-transitive privilege boundaries.',
  },
  {
    responsibility: 'Protocol Translation & Industrial Command Framing',
    existingSourceFiles: [
      'src/core/upf/fabric.ts',
      'src/core/upf/industrial-protocols.ts',
    ],
    existingStatus: 'implemented',
    consolidationDecision: 'preserve_and_delegate',
    implementationDetails:
      'Layer B industrial implementations (Siemens S7/Modbus TCP, OPC-UA, Rockwell) compile directly into UPF buildIndustrialCommand() frames.',
  },
  {
    responsibility: 'Universal Operation-to-Instruction Compilation & Typed Versioned IR (UOIC-IR v1.0)',
    existingSourceFiles: ['src/core/orchestration/engine.ts'],
    existingStatus: 'architectural_gap',
    consolidationDecision: 'new_cohesive_component',
    implementationDetails:
      'OrchestrationEngine handled high-level plans but lacked a strict compile-vs-execute IR, natural-language intent normalization, and Layer A -> Layer B resolution. Filled by UniversalOperationCompiler.',
  },
  {
    responsibility: 'Central Brain Coordination, URAL Arbitration & Failover Execution',
    existingSourceFiles: [
      'src/core/brain/central-brain.ts',
      'src/core/udca/arbitrator.ts',
      'src/core/messaging/bus.ts',
    ],
    existingStatus: 'implemented',
    consolidationDecision: 'preserve_and_delegate',
    implementationDetails:
      'UECL never replaces CAB or URAL. All USIC operations delegate directly to CentralApplicationBrain.executeCoordinatedOperation() and non-USIC operations acquire/release leases through ResourceArbitrator.',
  },
  {
    responsibility: 'Security, Identity, Scoped Authority & Interrupt-Driven Revocation (SDIM, SecurityEngine, DACP)',
    existingSourceFiles: [
      'src/core/sdim/engine.ts',
      'src/core/security/engine.ts',
      'src/core/dacp/protocol.ts',
    ],
    existingStatus: 'implemented',
    consolidationDecision: 'extend_and_unify',
    implementationDetails:
      'SecurityEngine grant revocation listeners and DACP onRevocationInterrupt hooks are extended to immediately terminate affected ARE autonomous routines and reclaim URAL leases.',
  },
  {
    responsibility: 'Autonomous Routine Lifecycle, Operating Windows, Dependency Sequencing & Reconnect Revalidation (ARE)',
    existingSourceFiles: ['src/core/eac/engine.ts'],
    existingStatus: 'partial',
    consolidationDecision: 'extend_and_unify',
    implementationDetails:
      'EAC had basic AutomationRule records but lacked Mode A/B separation, operating windows, DAG step dependencies, URAL contention deferral, disconnect/reconnect full revalidation, and revocation interrupts. Consolidated in AutonomousRoutineEngine.',
  },
  {
    responsibility: 'Adaptive Intelligence Feedback & Predictive Signals (SAIE)',
    existingSourceFiles: ['src/core/saie/engine.ts'],
    existingStatus: 'implemented',
    consolidationDecision: 'preserve_and_delegate',
    implementationDetails:
      'UECL reports verified outcomes to SAIE.recordOutcomeFeedback() and ARE conditional triggers consume SAIE degradation/shortage risk predictions strictly in advisory mode.',
  },
];

/**
 * Unified Operational Intelligence Coordinator (UOIC + UECL + ARE + Two-Layer Catalogue).
 *
 * Single cohesive operational subsystem attached to SoSCPlatform.
 */
export class OperationalIntelligenceCoordinator {
  readonly catalogue: UniversalOperationCatalogue;
  readonly uoic: UniversalOperationCompiler;
  readonly uecl: UniversalExecutionCompatibilityLayer;
  readonly are: AutonomousRoutineEngine;

  constructor(deps: {
    brain: CentralApplicationBrain;
    arbitrator: ResourceArbitrator;
    registry: CapabilityRegistry;
    udcr: UniversalDeviceCapabilityRegistry;
    ecosystemRegistry: ManufacturerCapabilityRegistry;
    upf: UniversalProtocolFabric;
    privilegeRouter: PrivilegeExecutionRouter;
    sdim: SdimSecurityKernel;
    security: SecurityEngine;
    saie: AdaptiveIntelligenceEngine;
    nodeIdentity: UniversalNodeIdentityManager;
    dacp?: DacpNodeEngine;
    windowsAgent?: WindowsHostAgentManager;
    storage?: StorageAdapter;
  }) {
    this.catalogue = new UniversalOperationCatalogue({
      registry: deps.registry,
      udcr: deps.udcr,
      ecosystemRegistry: deps.ecosystemRegistry,
      privilegeRouter: deps.privilegeRouter,
      security: deps.security,
      sdim: deps.sdim,
      storage: deps.storage,
    });

    this.uoic = new UniversalOperationCompiler({
      catalogue: this.catalogue,
      brain: deps.brain,
      arbitrator: deps.arbitrator,
      registry: deps.registry,
      udcr: deps.udcr,
      upf: deps.upf,
      privilegeRouter: deps.privilegeRouter,
      sdim: deps.sdim,
      security: deps.security,
      nodeIdentity: deps.nodeIdentity,
      dacp: deps.dacp,
    });

    this.uecl = new UniversalExecutionCompatibilityLayer({
      catalogue: this.catalogue,
      uoic: this.uoic,
      brain: deps.brain,
      arbitrator: deps.arbitrator,
      registry: deps.registry,
      udcr: deps.udcr,
      upf: deps.upf,
      privilegeRouter: deps.privilegeRouter,
      sdim: deps.sdim,
      security: deps.security,
      saie: deps.saie,
      nodeIdentity: deps.nodeIdentity,
      dacp: deps.dacp,
      windowsAgent: deps.windowsAgent,
    });

    this.are = new AutonomousRoutineEngine({
      catalogue: this.catalogue,
      uoic: this.uoic,
      uecl: this.uecl,
      arbitrator: deps.arbitrator,
      udcr: deps.udcr,
      sdim: deps.sdim,
      security: deps.security,
      saie: deps.saie,
      dacp: deps.dacp,
      storage: deps.storage,
    });
  }

  async hydrate(): Promise<void> {
    await this.catalogue.hydrate();
    await this.are.hydrate();
  }

  close(): void {
    this.are.close();
  }

  getConsolidationAuditReport() {
    return {
      generatedAt: new Date().toISOString(),
      versions: {
        uoicIr: UOIC_IR_VERSION,
        uecl: UECL_SPEC_VERSION,
        are: ARE_SPEC_VERSION,
      },
      architecturalInvariants: [
        'Zero duplicate execution engines: all USIC operations delegate to CentralApplicationBrain and non-USIC operations arbitrate via URAL.',
        'Strict separation of compilation (UOIC-IR v1.0) and execution (UECL).',
        'DECLARED and DISCOVERED capability states never authorise execution.',
        'Non-transitive privilege boundaries preserved across Linux, Android DPM/ADB/Root/Knox, Windows WHQL, and Tier 5 firmware.',
        'Interrupt-driven revocation immediately terminates active ARE routines and reclaims URAL leases.',
      ],
      consolidationMap: CONSOLIDATION_AUDIT_MAP,
    };
  }

  async getOverviewSnapshot() {
    const environment = await this.uecl.inspectTargetEnvironment();
    const routines = this.are.listRoutines();
    const recentHistory = this.are.listHistory(undefined, 25);
    const backgroundService = this.are.inspectBackgroundServiceCapabilities();
    const genericOperations = this.catalogue.listGenericOperations();
    const manufacturerImplementations = this.catalogue.listManufacturerImplementations();

    return {
      generatedAt: new Date().toISOString(),
      versions: {
        uoicIr: UOIC_IR_VERSION,
        uecl: UECL_SPEC_VERSION,
        are: ARE_SPEC_VERSION,
      },
      summary: {
        genericOperationsCount: genericOperations.length,
        manufacturerImplementationsCount: manufacturerImplementations.length,
        activeRoutinesCount: routines.filter((r) => r.state === 'active' || r.state === 'running').length,
        pendingApprovalRoutinesCount: routines.filter((r) => r.state === 'pending_approval').length,
        pausedDisconnectedRoutinesCount: routines.filter((r) => r.state === 'paused_device_disconnected').length,
        revokedRoutinesCount: routines.filter((r) => r.state === 'revoked_terminated').length,
        totalRoutinesCount: routines.length,
        recentHistoryCount: recentHistory.length,
      },
      environment,
      backgroundService,
      catalogue: {
        layerAGenericOperations: genericOperations,
        layerBManufacturerImplementations: manufacturerImplementations,
      },
      routines,
      recentHistory,
    };
  }
}
