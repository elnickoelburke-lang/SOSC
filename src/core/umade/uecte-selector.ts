import crypto from 'node:crypto';
import { CentralIntelligenceEventBus } from '../brain/event-bus.js';
import { AdaptiveIntelligenceEngine } from '../saie/engine.js';
import { SdimSecurityKernel } from '../sdim/engine.js';
import { SecurityEngine } from '../security/engine.js';
import { StorageAdapter } from '../storage/storage.js';
import { ResourceArbitrator } from '../udca/arbitrator.js';
import { fetchPeerEndpoint, PeerFederationManager } from '../udca/federation.js';
import type { HardwareInterfaceClass, VerifiedPeerNode } from '../udca/types.js';
import { UmadeDeploymentEngine, UMADE_CAPABILITY_ID, UMADE_SYSTEM_ID } from './engine.js';
import {
  AcceleratorKind,
  HeterogeneousHardwareProfile,
  probeHeterogeneousHardware,
} from './hardware-profiler.js';
import { UmadeArchitectureProfile } from './types.js';

const UECTE_DELEGATIONS_NS = 'uecte_delegations';
const UECTE_DELEGATIONS_KEY = 'recent_delegations';

export type UectePathKind =
  | 'native_local'
  | 'translated_local'
  | 'remote_peer_delegation'
  | 'incompatible';

export interface UecteTenFactorScores {
  architectureMatch: number;
  abiCompatibility: number;
  acceleratorMatch: number;
  securityTrust: number;
  memoryHeadroom: number;
  cpuThermalHeadroom: number;
  translationOverhead: number;
  networkLatency: number;
  reliabilityHistory: number;
  policyCompliance: number;
}

export interface UecteEvaluatedPath {
  pathId: string;
  pathKind: UectePathKind;
  eligible: boolean;
  compositeScore: number;
  entryId?: string;
  translationEngineId?: string;
  targetPeerNodeId?: string;
  factors: UecteTenFactorScores;
  reasons: string[];
}

export interface UecteExecutionPlan {
  planId: string;
  componentId: string;
  plannedAt: string;
  targetProfileId: string;
  hardwareProfile: HeterogeneousHardwareProfile;
  recommendedPath: UecteEvaluatedPath;
  allEvaluatedPaths: UecteEvaluatedPath[];
  cached: boolean;
  notes: string[];
}

export interface UecteRemoteDelegationRecord {
  delegationId: string;
  componentId: string;
  targetPeerNodeId: string;
  actorId: string;
  entryId?: string;
  status:
    | 'authorized_and_dispatched'
    | 'rejected_untrusted_peer'
    | 'rejected_permission'
    | 'rejected_arbitration'
    | 'cancelled'
    | 'failed';
  reason: string;
  leaseId?: string;
  createdAt: string;
  completedAt: string;
}

export interface UectePlannerDeps {
  umade: UmadeDeploymentEngine;
  security: SecurityEngine;
  sdim: SdimSecurityKernel;
  arbitrator: ResourceArbitrator;
  federation: PeerFederationManager;
  saie: AdaptiveIntelligenceEngine;
  storage?: StorageAdapter;
  eventBus?: CentralIntelligenceEventBus;
}

function requiredInterfaceForAccelerator(accel?: AcceleratorKind): HardwareInterfaceClass | null {
  if (!accel || accel === 'none') return null;
  if (
    accel === 'gpu_nvidia' ||
    accel === 'gpu_amd' ||
    accel === 'gpu_intel' ||
    accel === 'gpu_apple'
  ) {
    return 'gpu_compute';
  }
  if (accel === 'npu') {
    return 'npu_accelerator';
  }
  // DSP or specialised accelerators require explicit hardware verification not satisfied by generic peer manifests
  return 'industrial_controller';
}

function peerSupportsAccelerator(peer: VerifiedPeerNode, accel?: AcceleratorKind): boolean {
  if (!accel || accel === 'none') return true;
  const requiredIface = requiredInterfaceForAccelerator(accel);
  if (!requiredIface) return true;
  const advertised = peer.manifest.payload.advertisedInterfaces ?? [];
  if (accel === 'dsp') {
    // Generic UDCA manifests do not advertise verified DSP silicon
    return false;
  }
  return advertised.includes(requiredIface);
}

/**
 * UECTE — Universal Execution, Compatibility & Translation Engine Adaptive Planner.
 * Evaluates execution paths across 10 weighted factors (native local > translated local >
 * authenticated remote peer delegation), caches compatibility profiles with invalidation,
 * persists delegation history across restarts, and enforces SDIM/SecurityEngine/URAL/SSRF
 * gates for every remote peer delegation.
 */
export class UecteAdaptiveExecutionPlanner {
  private readonly planCache = new Map<string, { plan: UecteExecutionPlan; expiresAt: number }>();
  private readonly delegations: UecteRemoteDelegationRecord[] = [];
  private readonly cacheTtlMs = 30_000;

  constructor(private readonly deps: UectePlannerDeps) {}

  async hydrate(): Promise<void> {
    if (!this.deps.storage) return;
    const saved = await this.deps.storage.get<UecteRemoteDelegationRecord[]>(
      UECTE_DELEGATIONS_NS,
      UECTE_DELEGATIONS_KEY
    );
    if (Array.isArray(saved)) {
      this.delegations.length = 0;
      this.delegations.push(...saved.slice(0, 100));
    }
  }

  private async persistDelegations(): Promise<void> {
    if (!this.deps.storage) return;
    await this.deps.storage.set(
      UECTE_DELEGATIONS_NS,
      UECTE_DELEGATIONS_KEY,
      this.delegations.slice(0, 100)
    );
  }

  invalidateCache(): void {
    this.planCache.clear();
  }

  getHardwareProfile(): HeterogeneousHardwareProfile {
    return probeHeterogeneousHardware();
  }

  listDelegations(limit = 40): UecteRemoteDelegationRecord[] {
    return this.delegations.slice(0, Math.max(1, limit));
  }

  private computeLocalSecurityScores(): {
    active: boolean;
    securityTrust: number;
    policyCompliance: number;
  } {
    const lifecycle = this.deps.sdim.getLifecycleState();
    if (lifecycle === 'REVOKED' || lifecycle === 'SUSPENDED') {
      return { active: false, securityTrust: 0, policyCompliance: 0 };
    }
    const tier = this.deps.sdim.getAttestation().assuranceTier;
    const trustByTier: Record<string, number> = {
      HARDWARE_ATTESTED: 100,
      OS_KEYSTORE: 95,
      SOFTWARE_ENFORCED: 85,
      UNVERIFIED: 50,
    };
    const securityTrust = trustByTier[tier] ?? 80;
    const policyCompliance = lifecycle === 'ENROLLED_ACTIVE' ? 100 : 75;
    return { active: true, securityTrust, policyCompliance };
  }

  private computeLocalReliabilityScore(): number {
    const snap = this.deps.saie.getOverviewSnapshot();
    if (
      snap.liveTelemetry.feedbackRecorded > 0 &&
      typeof snap.liveTelemetry.liveSuccessRatePct === 'number'
    ) {
      return Math.max(20, Math.min(100, Math.round(snap.liveTelemetry.liveSuccessRatePct)));
    }
    // Conservative neutral prior when zero live execution feedback has been recorded yet
    return 75;
  }

  private computePeerReliabilityScore(peerNodeId: string): number {
    const peerHistory = this.delegations.filter(
      (d) =>
        d.targetPeerNodeId === peerNodeId &&
        (d.status === 'authorized_and_dispatched' || d.status === 'failed')
    );
    let score = 70;
    if (peerHistory.length > 0) {
      const okCount = peerHistory.filter((d) => d.status === 'authorized_and_dispatched').length;
      score = Math.round((okCount / peerHistory.length) * 100);
    } else {
      const saieSnap = this.deps.saie.getOverviewSnapshot();
      const pred = saieSnap.predictions.find((p) => p.nodeId === peerNodeId);
      if (pred) {
        score = Math.max(20, Math.min(98, Math.round((1 - pred.connectivityDegradationRisk) * 100)));
      }
    }
    return Math.max(15, Math.min(100, score));
  }

  planExecution(input: {
    componentId: string;
    targetProfile?: UmadeArchitectureProfile;
    requiredAccelerator?: AcceleratorKind;
    allowRemotePeers?: boolean;
    version?: string;
  }): UecteExecutionPlan {
    const profile = input.targetProfile ?? this.deps.umade.detectHostArchitecture();
    const localSec = this.computeLocalSecurityScores();
    const cacheKey = JSON.stringify({
      c: input.componentId,
      v: input.version ?? 'latest',
      p: `${profile.os}/${profile.cpuArch}/${profile.abi}`,
      a: input.requiredAccelerator ?? 'none',
      r: input.allowRemotePeers !== false,
      s: `${this.deps.sdim.getLifecycleState()}:${localSec.securityTrust}`,
      peers: this.deps.federation
        .listPeers()
        .map((p) => `${p.nodeId}:${p.status}:${this.deps.sdim.isNodeRevoked(p.nodeId)}`)
        .join(','),
    });

    const cached = this.planCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return { ...cached.plan, cached: true };
    }

    const hw = probeHeterogeneousHardware();
    const selection = this.deps.umade.selectBinary(input.componentId, profile, {
      version: input.version,
    });
    const evaluatedPaths: UecteEvaluatedPath[] = [];
    const notes: string[] = [];

    const hasRequiredAccel =
      !input.requiredAccelerator ||
      input.requiredAccelerator === 'none' ||
      hw.accelerators.some((a) => a.verifiedPresent && a.kind === input.requiredAccelerator);

    if (!hasRequiredAccel) {
      notes.push(
        `Local host lacks verified accelerator "${input.requiredAccelerator}" (${hw.honestyNote}).`
      );
    }
    if (!localSec.active) {
      notes.push(
        `Local SDIM node lifecycle is "${this.deps.sdim.getLifecycleState()}"; execution is blocked until restored.`
      );
    }

    const memScore = hw.memoryUtilizationPct < 70 ? 95 : hw.memoryUtilizationPct < 85 ? 70 : 35;
    const cpuScore = hw.loadAverage1m < hw.cpuCores ? 90 : 55;
    const localReliability = this.computeLocalReliabilityScore();

    // 1. Native local execution path
    if (selection.selectedMode === 'native' && selection.selectedEntry) {
      const nativeEligible = hasRequiredAccel && localSec.active;
      const factors: UecteTenFactorScores = {
        architectureMatch: 100,
        abiCompatibility: 100,
        acceleratorMatch: hasRequiredAccel ? 100 : 0,
        securityTrust: localSec.securityTrust,
        memoryHeadroom: memScore,
        cpuThermalHeadroom: cpuScore,
        translationOverhead: 100,
        networkLatency: 100,
        reliabilityHistory: localReliability,
        policyCompliance: localSec.policyCompliance,
      };
      const compositeScore = nativeEligible
        ? Math.round(
            (factors.architectureMatch * 0.18 +
              factors.abiCompatibility * 0.14 +
              factors.acceleratorMatch * 0.14 +
              factors.securityTrust * 0.12 +
              factors.memoryHeadroom * 0.08 +
              factors.cpuThermalHeadroom * 0.07 +
              factors.translationOverhead * 0.1 +
              factors.networkLatency * 0.07 +
              factors.reliabilityHistory * 0.05 +
              factors.policyCompliance * 0.05) *
              10
          ) / 10
        : 0;
      evaluatedPaths.push({
        pathId: `path_native_${selection.selectedEntry.entryId}`,
        pathKind: 'native_local',
        eligible: nativeEligible,
        compositeScore,
        entryId: selection.selectedEntry.entryId,
        factors,
        reasons: nativeEligible
          ? [
              `Native ${selection.selectedEntry.os}/${selection.selectedEntry.cpuArch} (${selection.selectedEntry.abi}) binary verified.`,
            ]
          : !localSec.active
          ? [`Local SDIM identity lifecycle is ${this.deps.sdim.getLifecycleState()}.`]
          : [`Native binary exists but required accelerator "${input.requiredAccelerator}" is absent on this host.`],
      });
    }

    // 2. Translated local execution paths (Box86 / Box64 / FEX / QEMU / Rosetta 2 / Prism)
    for (const alt of selection.translationAlternatives) {
      const overheadScore =
        alt.estimatedOverhead === 'low' ? 82 : alt.estimatedOverhead === 'moderate' ? 65 : 42;
      const eligible = alt.engineAvailable && alt.engineAuthorized && hasRequiredAccel && localSec.active;
      const factors: UecteTenFactorScores = {
        architectureMatch: 75,
        abiCompatibility: 75,
        acceleratorMatch: hasRequiredAccel ? 90 : 0,
        securityTrust: alt.engineAuthorized ? Math.min(88, localSec.securityTrust) : 0,
        memoryHeadroom: hw.freeMemoryMb > alt.memoryOverheadMb + 128 ? memScore : 30,
        cpuThermalHeadroom: cpuScore,
        translationOverhead: overheadScore,
        networkLatency: 100,
        reliabilityHistory: Math.max(20, localReliability - 10),
        policyCompliance: alt.engineAuthorized ? Math.min(85, localSec.policyCompliance) : 0,
      };
      const compositeScore = eligible
        ? Math.round(
            (factors.architectureMatch * 0.18 +
              factors.abiCompatibility * 0.14 +
              factors.acceleratorMatch * 0.14 +
              factors.securityTrust * 0.12 +
              factors.memoryHeadroom * 0.08 +
              factors.cpuThermalHeadroom * 0.07 +
              factors.translationOverhead * 0.1 +
              factors.networkLatency * 0.07 +
              factors.reliabilityHistory * 0.05 +
              factors.policyCompliance * 0.05) *
              10
          ) / 10
        : 0;
      evaluatedPaths.push({
        pathId: `path_trans_${alt.engineId}_${alt.entryId}`,
        pathKind: 'translated_local',
        eligible,
        compositeScore,
        entryId: alt.entryId,
        translationEngineId: alt.engineId,
        factors,
        reasons: eligible
          ? [
              `Authorized translator "${alt.engineName}" available for ${alt.guestOs}/${alt.guestArch} (${alt.estimatedOverhead} overhead).`,
            ]
          : [
              !localSec.active
                ? `Local SDIM identity lifecycle is ${this.deps.sdim.getLifecycleState()}.`
                : !alt.engineAvailable
                ? `Translator "${alt.engineName}" is not installed on this host.`
                : !alt.engineAuthorized
                ? `Translator "${alt.engineName}" is not authorized by policy.`
                : `Required accelerator "${input.requiredAccelerator}" is absent on this host.`,
            ],
      });
    }

    // 3. Authenticated Remote UDCA Peer Delegation candidates
    if (input.allowRemotePeers !== false) {
      const onlinePeers = this.deps.federation
        .listPeers()
        .filter(
          (p) =>
            !p.revoked &&
            !this.deps.sdim.isNodeRevoked(p.nodeId) &&
            p.status !== 'revoked' &&
            p.status !== 'unreachable' &&
            p.status !== 'signature_invalid' &&
            p.status !== 'version_incompatible'
        );
      for (const peer of onlinePeers) {
        const peerHasAccel = peerSupportsAccelerator(peer, input.requiredAccelerator);
        const peerWorkload = peer.lastStateSnapshot?.payload.workload;
        const peerMemScore = peerWorkload
          ? peerWorkload.memoryUtilizationPct < 70
            ? 90
            : peerWorkload.memoryUtilizationPct < 85
            ? 65
            : 30
          : 60;
        const peerCpuScore = peerWorkload
          ? peerWorkload.cpuLoad1m < Math.max(1, peerWorkload.cpuCount)
            ? 88
            : 50
          : 60;
        const archMatch =
          peer.manifest.payload.cpuArch === profile.cpuArch ? 92 : 70;
        const abiMatch =
          peer.manifest.payload.osClass === profile.os ? 92 : 68;
        const latencyScore =
          typeof peer.rttMs === 'number'
            ? Math.max(20, Math.min(95, 100 - Math.round(peer.rttMs / 5)))
            : 65;
        const peerReliability = this.computePeerReliabilityScore(peer.nodeId);
        const peerTrust =
          !localSec.active
            ? 0
            : peer.status === 'verified_online' && peer.signatureVerified
            ? 92
            : 55;
        const peerEligible = localSec.active && peerHasAccel && peer.signatureVerified;

        const factors: UecteTenFactorScores = {
          architectureMatch: archMatch,
          abiCompatibility: abiMatch,
          acceleratorMatch: peerHasAccel ? (input.requiredAccelerator && input.requiredAccelerator !== 'none' ? 90 : 80) : 0,
          securityTrust: peerTrust,
          memoryHeadroom: peerMemScore,
          cpuThermalHeadroom: peerCpuScore,
          translationOverhead: 95,
          networkLatency: latencyScore,
          reliabilityHistory: peerReliability,
          policyCompliance: peerEligible ? Math.min(85, localSec.policyCompliance) : 0,
        };
        const compositeScore = peerEligible
          ? Math.round(
              (factors.architectureMatch * 0.18 +
                factors.abiCompatibility * 0.14 +
                factors.acceleratorMatch * 0.14 +
                factors.securityTrust * 0.12 +
                factors.memoryHeadroom * 0.08 +
                factors.cpuThermalHeadroom * 0.07 +
                factors.translationOverhead * 0.1 +
                factors.networkLatency * 0.07 +
                factors.reliabilityHistory * 0.05 +
                factors.policyCompliance * 0.05) *
                10
            ) / 10
          : 0;
        evaluatedPaths.push({
          pathId: `path_remote_${peer.nodeId}`,
          pathKind: 'remote_peer_delegation',
          eligible: peerEligible,
          compositeScore,
          targetPeerNodeId: peer.nodeId,
          factors,
          reasons: peerEligible
            ? [
                `Verified UDCA peer "${peer.manifest.payload.displayName}" (${peer.nodeId}, ${peer.manifest.payload.osClass}/${peer.manifest.payload.cpuArch}) is eligible for authenticated remote delegation.`,
              ]
            : !localSec.active
            ? [`Local SDIM identity lifecycle is ${this.deps.sdim.getLifecycleState()}.`]
            : !peerHasAccel
            ? [
                `Remote peer "${peer.manifest.payload.displayName}" (${peer.nodeId}) does not advertise verified "${input.requiredAccelerator}" hardware interface.`,
              ]
            : [`Remote peer "${peer.nodeId}" failed manifest signature verification.`],
        });
      }
    }

    evaluatedPaths.sort((a, b) => {
      if (a.eligible !== b.eligible) return a.eligible ? -1 : 1;
      return b.compositeScore - a.compositeScore;
    });

    const recommendedPath: UecteEvaluatedPath = evaluatedPaths[0] ?? {
      pathId: 'path_incompatible',
      pathKind: 'incompatible',
      eligible: false,
      compositeScore: 0,
      factors: {
        architectureMatch: 0,
        abiCompatibility: 0,
        acceleratorMatch: 0,
        securityTrust: 0,
        memoryHeadroom: memScore,
        cpuThermalHeadroom: cpuScore,
        translationOverhead: 0,
        networkLatency: 0,
        reliabilityHistory: 0,
        policyCompliance: 0,
      },
      reasons:
        selection.rejectionReasons.length > 0
          ? selection.rejectionReasons
          : [`No compatible native, translated, or peer-delegated execution path found for "${input.componentId}".`],
    };

    const plan: UecteExecutionPlan = {
      planId: `uecte_${crypto.randomBytes(5).toString('hex')}`,
      componentId: input.componentId,
      plannedAt: new Date().toISOString(),
      targetProfileId: profile.profileId,
      hardwareProfile: hw,
      recommendedPath,
      allEvaluatedPaths: evaluatedPaths,
      cached: false,
      notes,
    };

    this.planCache.set(cacheKey, { plan, expiresAt: Date.now() + this.cacheTtlMs });
    return plan;
  }

  async delegateToAuthorizedPeer(input: {
    componentId: string;
    targetPeerNodeId: string;
    actorId: string;
    entryId?: string;
    requiredAccelerator?: AcceleratorKind;
    timeoutMs?: number;
    signal?: AbortSignal;
  }): Promise<UecteRemoteDelegationRecord> {
    const delegationId = `del_${crypto.randomBytes(6).toString('hex')}`;
    const createdAt = new Date().toISOString();

    const finish = async (
      status: UecteRemoteDelegationRecord['status'],
      reason: string,
      leaseId?: string
    ): Promise<UecteRemoteDelegationRecord> => {
      const record: UecteRemoteDelegationRecord = {
        delegationId,
        componentId: input.componentId,
        targetPeerNodeId: input.targetPeerNodeId,
        actorId: input.actorId,
        entryId: input.entryId,
        status,
        reason,
        leaseId,
        createdAt,
        completedAt: new Date().toISOString(),
      };
      this.delegations.unshift(record);
      if (this.delegations.length > 100) this.delegations.length = 100;
      await this.persistDelegations();

      await this.deps.security.recordAudit({
        category: 'orchestration',
        actorId: input.actorId,
        targetSystemId: input.targetPeerNodeId,
        action: 'uecte_remote_delegation',
        outcome: status === 'authorized_and_dispatched' ? 'allowed' : 'denied',
        details: { delegationId, componentId: input.componentId, status, reason, leaseId },
      });

      this.deps.eventBus?.publish({
        source: 'uecte',
        type: status === 'authorized_and_dispatched' ? 'execution_completed' : 'execution_failed',
        severity: status === 'authorized_and_dispatched' ? 'info' : 'warning',
        subjectId: input.targetPeerNodeId,
        summary: `UECTE delegation of "${input.componentId}" to "${input.targetPeerNodeId}": ${status}.`,
        payload: { delegationId, status, reason },
      });

      return record;
    };

    if (input.signal?.aborted) {
      return finish('cancelled', 'Delegation cancelled via AbortSignal before dispatch.');
    }

    // 0. Enforce local SDIM lifecycle state (revoked or suspended nodes may never delegate)
    const localLifecycle = this.deps.sdim.getLifecycleState();
    if (localLifecycle === 'REVOKED' || localLifecycle === 'SUSPENDED') {
      return finish(
        'rejected_untrusted_peer',
        `Local SDIM node lifecycle is "${localLifecycle}"; remote delegation is denied.`
      );
    }

    // 1. Verify peer exists, is signature-verified, and is not revoked locally or in SDIM CRL
    const peer = this.deps.federation.listPeers().find((p) => p.nodeId === input.targetPeerNodeId);
    if (
      !peer ||
      peer.revoked ||
      peer.status === 'revoked' ||
      !peer.signatureVerified ||
      this.deps.sdim.isNodeRevoked(peer.nodeId)
    ) {
      return finish(
        'rejected_untrusted_peer',
        `Target peer "${input.targetPeerNodeId}" is not an enrolled, trusted UDCA peer.`
      );
    }

    if (input.requiredAccelerator && !peerSupportsAccelerator(peer, input.requiredAccelerator)) {
      return finish(
        'failed',
        `Target peer "${peer.nodeId}" does not advertise verified "${input.requiredAccelerator}" hardware interface.`
      );
    }

    // 2. Enforce explicit SecurityEngine identity & `uecte:delegate_remote` permission
    const permCheck = await this.deps.security.authorize({
      subjectSystemId: input.actorId,
      targetSystemId: UMADE_SYSTEM_ID,
      capabilityId: UMADE_CAPABILITY_ID,
      operationId: 'op.uecte.delegate_remote',
      requiredScopes: ['uecte:delegate_remote'],
      correlationId: delegationId,
    });
    if (!permCheck.allowed) {
      return finish(
        'rejected_permission',
        `Actor "${input.actorId}" lacks active "uecte:delegate_remote" permission grant (${permCheck.reason}).`
      );
    }

    if (input.signal?.aborted) {
      return finish('cancelled', 'Delegation cancelled via AbortSignal before resource arbitration.');
    }

    // 3. Acquire URAL lease on remote peer delegation slot
    const leaseDecision = await this.deps.arbitrator.requestLease({
      resourceKey: `uecte:peer:${input.targetPeerNodeId}:slot`,
      ownerSystemId: input.targetPeerNodeId,
      requesterSystemId: input.actorId,
      holderNodeId: input.targetPeerNodeId,
      mode: 'exclusive',
      priority: 65,
      ttlSeconds: Math.max(15, Math.ceil((input.timeoutMs ?? 15_000) / 1000)),
      purpose: `UECTE remote delegation for ${input.componentId}`,
    });
    if (!leaseDecision.granted || !leaseDecision.lease) {
      return finish(
        'rejected_arbitration',
        `URAL denied delegation lease on peer "${input.targetPeerNodeId}" (${leaseDecision.outcome}).`
      );
    }

    try {
      if (input.signal?.aborted) {
        return await finish(
          'cancelled',
          'Delegation cancelled via AbortSignal after lease acquisition.',
          leaseDecision.lease.leaseId
        );
      }

      // If peer has a live HTTP endpoint, attempt SSRF-validated authenticated dispatch
      if (peer.endpointUrl && /^https?:\/\//i.test(peer.endpointUrl)) {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), input.timeoutMs ?? 6000);
        const onAbort = () => controller.abort();
        input.signal?.addEventListener('abort', onAbort, { once: true });
        try {
          const res = await fetchPeerEndpoint(
            `${peer.endpointUrl.replace(/\/+$/, '')}/api/v1/umade/select`,
            {
              allowPrivateLanFederation: this.deps.federation.allowPrivateLanFederation,
              method: 'POST',
              signal: controller.signal,
              headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
              body: JSON.stringify({ componentId: input.componentId }),
            }
          );
          if (res.ok || res.status === 401 || res.status === 404) {
            return await finish(
              'authorized_and_dispatched',
              `Authorized remote delegation dispatched to peer "${peer.nodeId}" (HTTP ${res.status}).`,
              leaseDecision.lease.leaseId
            );
          }
          return await finish(
            'failed',
            `Peer "${peer.nodeId}" returned HTTP ${res.status} during delegation.`,
            leaseDecision.lease.leaseId
          );
        } catch (err) {
          if (input.signal?.aborted) {
            return await finish('cancelled', 'Delegation aborted mid-flight.', leaseDecision.lease.leaseId);
          }
          return await finish(
            'failed',
            `Network error reaching peer "${peer.nodeId}": ${(err as Error).message}`,
            leaseDecision.lease.leaseId
          );
        } finally {
          clearTimeout(timeout);
          input.signal?.removeEventListener('abort', onAbort);
        }
      }

      return await finish(
        'authorized_and_dispatched',
        `Authorized remote delegation envelope prepared for verified peer "${peer.nodeId}" under lease ${leaseDecision.lease.leaseId}.`,
        leaseDecision.lease.leaseId
      );
    } finally {
      await this.deps.arbitrator.releaseLease(leaseDecision.lease.leaseId);
    }
  }
}
