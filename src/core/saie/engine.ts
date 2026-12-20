import crypto from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { computeAssuranceWeight } from '../sdim/engine.js';
import { MemoryStorageAdapter, StorageAdapter } from '../storage/storage.js';
import {
  aggregateFederatedWeights,
  ContextualOutcomeRanker,
  HoltTrendAnomalyDetector,
  OnlineLogisticModel,
  SequencePatternMiner,
} from './models.js';
import {
  SAIE_SECURITY_BOUNDARY_POLICY,
  SAIE_SPEC_VERSION,
  SaieBenchmarkMetrics,
  SaieCandidateInput,
  SaieDeviceComputeProfile,
  SaieFederatedAggregationResult,
  SaieFederatedUpdatePayload,
  SaieInefficiencyAlert,
  SaieLearningEffectivenessMetrics,
  SaieModelValidationReport,
  SaieModelVersionSnapshot,
  SaieOutcomeFeedback,
  SaiePoisoningRejectionRecord,
  SaiePredictionReport,
  SaieRankAssignmentResult,
  SaieRankedCandidate,
  SaieResourceArbitrationAdvisory,
  SaieTelemetryObservation,
} from './types.js';

const SAIE_STATE_NS = 'saie_state';
const SAIE_VERSIONS_NS = 'saie_model_versions';
const SAIE_STATE_KEY = 'active_engine_state';

interface PersistedSaieState {
  activeVersionId: string;
  deviceProfile: SaieDeviceComputeProfile;
  connectivityModel: ReturnType<OnlineLogisticModel['exportState']>;
  shortageModel: ReturnType<OnlineLogisticModel['exportState']>;
  ranker: ReturnType<ContextualOutcomeRanker['exportState']>;
  trends: ReturnType<HoltTrendAnomalyDetector['exportState']>;
  patterns: ReturnType<SequencePatternMiner['exportState']>;
  resourceStats: Record<string, { requests: number; conflicts: number; avgTtl: number }>;
  liveTelemetryCounts: {
    observationsIngested: number;
    feedbackRecorded: number;
    successfulOutcomes: number;
    unsuccessfulOutcomes: number;
    recommendationsServed: number;
    poisoningAttemptsBlocked: number;
  };
  alerts: SaieInefficiencyAlert[];
  poisoningLog: SaiePoisoningRejectionRecord[];
  outcomeHistory?: Array<{
    timestamp: string;
    succeeded: boolean;
    latencyMs: number;
    contended: boolean;
  }>;
  lastBenchmark: SaieBenchmarkMetrics | null;
  updatedAt: string;
}

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.floor(sorted.length * p));
  return Math.round(sorted[idx] * 1000) / 1000;
}

/**
 * SoSC Adaptive Intelligence Engine (SAIE).
 *
 * Operates strictly as an embedded, lightweight, pure-TypeScript statistical & online ML
 * intelligence capability supporting the existing SoSC central coordination brain.
 *
 * Continuous Learning Loop:
 *   Observe -> Analyse -> Predict -> Recommend -> Execute through authorised components -> Measure outcome -> Improve
 *
 * Governance & Security Guarantees:
 * - Strictly advisory; NEVER overrides authentication, cryptographic trust, permissions,
 *   federation membership, lease ownership, or resource arbitration security.
 * - Full model versioning, holdout/prequential validation gating, drift & latency monitoring,
 *   instant rollback, and poisoning/Byzantine protection.
 */
export class AdaptiveIntelligenceEngine {
  readonly securityPolicy = SAIE_SECURITY_BOUNDARY_POLICY;

  private readonly storage: StorageAdapter;
  private deviceProfile: SaieDeviceComputeProfile;

  // 5 features: [rttNorm, consecutiveFailuresNorm, cpuLoadNorm, memUtilNorm, activeLeasePressure]
  private readonly connectivityModel = new OnlineLogisticModel(5, {
    initialWeights: [1.4, 1.8, 0.5, 0.6, 0.2],
    initialBias: -1.6,
  });
  // 5 features: [memUtilNorm, cpuLoadNorm, activeLeaseNorm, queueDepthNorm, contendedFlag]
  private readonly shortageModel = new OnlineLogisticModel(5, {
    initialWeights: [1.5, 0.9, 0.8, 1.3, 1.1],
    initialBias: -1.7,
  });

  private readonly ranker = new ContextualOutcomeRanker();
  private readonly trends = new HoltTrendAnomalyDetector();
  private readonly patterns = new SequencePatternMiner();

  private resourceStats = new Map<string, { requests: number; conflicts: number; avgTtl: number }>();
  private latestNodeObservations = new Map<string, SaieTelemetryObservation>();
  private versions = new Map<string, SaieModelVersionSnapshot>();
  private activeVersionId = 'saie_v1_genesis';

  private liveCounts = {
    observationsIngested: 0,
    feedbackRecorded: 0,
    successfulOutcomes: 0,
    unsuccessfulOutcomes: 0,
    recommendationsServed: 0,
    poisoningAttemptsBlocked: 0,
  };
  private inferenceLatenciesMs: number[] = [];
  private alerts: SaieInefficiencyAlert[] = [];
  private poisoningLog: SaiePoisoningRejectionRecord[] = [];
  private outcomeHistory: Array<{
    timestamp: string;
    succeeded: boolean;
    latencyMs: number;
    contended: boolean;
  }> = [];
  private lastBenchmark: SaieBenchmarkMetrics | null = null;

  constructor(
    storage?: StorageAdapter,
    options: { deviceProfile?: SaieDeviceComputeProfile } = {}
  ) {
    this.storage = storage ?? new MemoryStorageAdapter();
    this.deviceProfile = options.deviceProfile ?? 'full_trainer';
  }

  async hydrate(): Promise<void> {
    const savedVersions = await this.storage.list<SaieModelVersionSnapshot>(SAIE_VERSIONS_NS);
    this.versions.clear();
    for (const v of savedVersions) {
      this.versions.set(v.versionId, v);
    }

    const saved = await this.storage.get<PersistedSaieState>(SAIE_STATE_NS, SAIE_STATE_KEY);
    if (saved) {
      this.activeVersionId = saved.activeVersionId || 'saie_v1_genesis';
      this.deviceProfile = saved.deviceProfile || this.deviceProfile;
      this.connectivityModel.loadState(saved.connectivityModel);
      this.shortageModel.loadState(saved.shortageModel);
      this.ranker.loadState(saved.ranker);
      this.trends.loadState(saved.trends);
      this.patterns.loadState(saved.patterns);
      this.resourceStats = new Map(Object.entries(saved.resourceStats ?? {}));
      this.liveCounts = { ...this.liveCounts, ...(saved.liveTelemetryCounts ?? {}) };
      this.alerts = Array.isArray(saved.alerts) ? saved.alerts.slice(0, 60) : [];
      this.poisoningLog = Array.isArray(saved.poisoningLog) ? saved.poisoningLog.slice(0, 60) : [];
      this.outcomeHistory = Array.isArray(saved.outcomeHistory) ? saved.outcomeHistory.slice(-200) : [];
      this.lastBenchmark = saved.lastBenchmark ?? null;
    }

    if (this.versions.size === 0) {
      await this.createModelSnapshot('Initial genesis validated baseline', true);
    }
  }

  private async persist(): Promise<void> {
    const state: PersistedSaieState = {
      activeVersionId: this.activeVersionId,
      deviceProfile: this.deviceProfile,
      connectivityModel: this.connectivityModel.exportState(),
      shortageModel: this.shortageModel.exportState(),
      ranker: this.ranker.exportState(),
      trends: this.trends.exportState(),
      patterns: this.patterns.exportState(),
      resourceStats: Object.fromEntries(this.resourceStats.entries()),
      liveTelemetryCounts: { ...this.liveCounts },
      alerts: this.alerts.slice(0, 60),
      poisoningLog: this.poisoningLog.slice(0, 60),
      outcomeHistory: this.outcomeHistory.slice(-200),
      lastBenchmark: this.lastBenchmark,
      updatedAt: new Date().toISOString(),
    };
    await this.storage.set(SAIE_STATE_NS, SAIE_STATE_KEY, state);
  }

  private recordAlert(alert: Omit<SaieInefficiencyAlert, 'alertId' | 'detectedAt'>): void {
    this.alerts.unshift({
      alertId: `saie_al_${crypto.randomBytes(5).toString('hex')}`,
      detectedAt: new Date().toISOString(),
      ...alert,
    });
    if (this.alerts.length > 60) {
      this.alerts = this.alerts.slice(0, 60);
    }
  }

  private recordPoisoningRejection(
    sourceNodeId: string,
    category: SaiePoisoningRejectionRecord['category'],
    reason: string
  ): void {
    this.liveCounts.poisoningAttemptsBlocked += 1;
    this.poisoningLog.unshift({
      rejectionId: `saie_pois_${crypto.randomBytes(5).toString('hex')}`,
      timestamp: new Date().toISOString(),
      sourceNodeId,
      category,
      reason,
    });
    if (this.poisoningLog.length > 60) {
      this.poisoningLog = this.poisoningLog.slice(0, 60);
    }
    this.recordAlert({
      severity: 'warning',
      targetId: sourceNodeId,
      category: 'poisoning_blocked',
      summary: `Blocked untrusted or malformed training data from ${sourceNodeId}: ${reason}`,
      recommendedAction: 'Audit peer credentials and inspect SDIM revocation status.',
    });
  }

  private buildConnectivityFeatures(obs: {
    rttMs?: number | null;
    consecutiveFailures?: number;
    cpuLoadNorm?: number;
    memoryUtilizationPct?: number;
    activeLeaseCount?: number;
  }): number[] {
    return [
      Math.min(2.5, Math.max(0, (obs.rttMs ?? 20) / 400)),
      Math.min(3.0, Math.max(0, (obs.consecutiveFailures ?? 0) / 2)),
      Math.min(2.0, Math.max(0, obs.cpuLoadNorm ?? 0.2)),
      Math.min(1.5, Math.max(0, (obs.memoryUtilizationPct ?? 30) / 100)),
      Math.min(2.0, Math.max(0, (obs.activeLeaseCount ?? 0) / 8)),
    ];
  }

  private buildShortageFeatures(obs: {
    memoryUtilizationPct?: number;
    cpuLoadNorm?: number;
    activeLeaseCount?: number;
    queueDepth?: number;
    contended?: boolean;
  }): number[] {
    return [
      Math.min(1.5, Math.max(0, (obs.memoryUtilizationPct ?? 30) / 100)),
      Math.min(2.0, Math.max(0, obs.cpuLoadNorm ?? 0.2)),
      Math.min(2.0, Math.max(0, (obs.activeLeaseCount ?? 0) / 6)),
      Math.min(2.5, Math.max(0, (obs.queueDepth ?? 0) / 4)),
      obs.contended ? 1.0 : 0.0,
    ];
  }

  /**
   * Stage 1 & 2 of Continuous Loop: OBSERVE -> ANALYSE.
   * Rejects unauthenticated or poisoned/non-finite telemetry before touching any model weights.
   */
  async observeTelemetry(
    obs: SaieTelemetryObservation,
    options: { isRevokedSource?: boolean } = {}
  ): Promise<{ accepted: boolean; prediction?: SaiePredictionReport; reason?: string }> {
    if (!obs?.sourceNodeId?.trim()) {
      return { accepted: false, reason: 'sourceNodeId is required.' };
    }
    if (options.isRevokedSource) {
      this.recordPoisoningRejection(
        obs.sourceNodeId,
        'revoked_peer_source',
        'Revoked peer telemetry cannot enter SAIE learning pipelines.'
      );
      await this.persist();
      return { accepted: false, reason: 'Revoked peer source rejected.' };
    }
    if (!obs.sourceAuthenticated) {
      this.recordPoisoningRejection(
        obs.sourceNodeId,
        'unauthenticated_source',
        'Unauthenticated telemetry rejected by SAIE trust-gated ingestion.'
      );
      await this.persist();
      return { accepted: false, reason: 'Unauthenticated telemetry rejected.' };
    }

    const numericFields = [
      obs.rttMs,
      obs.cpuLoadNorm,
      obs.memoryUtilizationPct,
      obs.consecutiveFailures,
      obs.activeLeaseCount,
      obs.queueDepth,
    ].filter((v) => v !== undefined);

    if (numericFields.some((v) => typeof v !== 'number' || !Number.isFinite(v))) {
      this.recordPoisoningRejection(
        obs.sourceNodeId,
        'nan_or_infinite_feature',
        'Non-finite (NaN/Infinity) feature values detected in telemetry.'
      );
      await this.persist();
      return { accepted: false, reason: 'Non-finite numeric telemetry rejected.' };
    }

    // Extreme spoofing guard (e.g. negative memory or impossible 100000% utilization)
    if (
      (obs.memoryUtilizationPct !== undefined && (obs.memoryUtilizationPct < 0 || obs.memoryUtilizationPct > 100)) ||
      (obs.rttMs !== undefined && (obs.rttMs < 0 || obs.rttMs > 120_000)) ||
      (obs.cpuLoadNorm !== undefined && (obs.cpuLoadNorm < 0 || obs.cpuLoadNorm > 64))
    ) {
      this.recordPoisoningRejection(
        obs.sourceNodeId,
        'extreme_outlier_clipped',
        'Physically impossible telemetry range rejected to prevent model poisoning.'
      );
      await this.persist();
      return { accepted: false, reason: 'Out-of-range telemetry rejected by poisoning guard.' };
    }

    this.liveCounts.observationsIngested += 1;
    this.latestNodeObservations.set(obs.sourceNodeId, {
      ...obs,
      timestamp: obs.timestamp ?? new Date().toISOString(),
    });

    // Update trend & anomaly detectors
    let memAnomaly = { forecastNext: obs.memoryUtilizationPct ?? 30, zScore: 0, isAnomaly: false };
    let rttAnomaly = { forecastNext: obs.rttMs ?? 20, zScore: 0, isAnomaly: false };
    if (typeof obs.memoryUtilizationPct === 'number') {
      memAnomaly = this.trends.observe(`mem:${obs.sourceNodeId}`, obs.memoryUtilizationPct);
    }
    if (typeof obs.rttMs === 'number') {
      rttAnomaly = this.trends.observe(`rtt:${obs.sourceNodeId}`, obs.rttMs);
    }

    // Update recurring sequence pattern miner
    if (obs.eventKind) {
      this.patterns.observeEvent(obs.sourceNodeId, obs.eventKind);
    }

    // Update resource contention stats when resourceKey present
    if (obs.resourceKey) {
      const st = this.resourceStats.get(obs.resourceKey) ?? { requests: 0, conflicts: 0, avgTtl: 60 };
      st.requests += 1;
      if (obs.contended) st.conflicts += 1;
      this.resourceStats.set(obs.resourceKey, st);
    }

    // Train online models only if device profile permits training
    if (this.deviceProfile !== 'inference_only') {
      if (typeof obs.connectivityDegraded === 'boolean') {
        this.connectivityModel.update(
          this.buildConnectivityFeatures(obs),
          obs.connectivityDegraded ? 1 : 0
        );
      }
      if (typeof obs.resourceShortage === 'boolean') {
        this.shortageModel.update(
          this.buildShortageFeatures(obs),
          obs.resourceShortage ? 1 : 0
        );
      }
    }

    const prediction = this.predictNodeRisk(obs.sourceNodeId, obs);
    if (memAnomaly.isAnomaly || rttAnomaly.isAnomaly) {
      this.recordAlert({
        severity: prediction.riskLevel === 'high' ? 'critical' : 'warning',
        targetId: obs.sourceNodeId,
        category: rttAnomaly.isAnomaly ? 'connectivity_drift' : 'resource_shortage',
        summary: `Anomalous ${rttAnomaly.isAnomaly ? 'latency' : 'memory'} trajectory on ${obs.sourceNodeId} (z=${Math.max(Math.abs(memAnomaly.zScore), Math.abs(rttAnomaly.zScore)).toFixed(2)}).`,
        recommendedAction: prediction.recommendedAdvisoryAction,
      });
    }

    await this.persist();
    return { accepted: true, prediction };
  }

  /**
   * Stage 6 & 7 of Continuous Loop: MEASURE OUTCOME -> IMPROVE.
   * Explicitly distinguishes successful vs. unsuccessful operational outcomes.
   */
  async recordOutcomeFeedback(feedback: SaieOutcomeFeedback): Promise<{
    recorded: boolean;
    providerPosteriorSuccessRate: number;
    totalProviderSamples: number;
  }> {
    this.liveCounts.feedbackRecorded += 1;
    if (feedback.succeeded) {
      this.liveCounts.successfulOutcomes += 1;
    } else {
      this.liveCounts.unsuccessfulOutcomes += 1;
    }
    this.outcomeHistory.push({
      timestamp: feedback.timestamp ?? new Date().toISOString(),
      succeeded: Boolean(feedback.succeeded),
      latencyMs: Math.max(0, Number.isFinite(feedback.latencyMs) ? feedback.latencyMs : 0),
      contended: Boolean(feedback.contentionOccurred),
    });
    if (this.outcomeHistory.length > 200) {
      this.outcomeHistory = this.outcomeHistory.slice(-200);
    }

    const prior = this.ranker.getProviderStats(feedback.sourceNodeId, feedback.systemId, feedback.capabilityId);
    const memHeadroom = 1 - Math.min(1, (feedback.contextFeatures?.memoryUtilizationPct ?? 35) / 100);
    const latencyScore = 1 / (1 + Math.max(0, feedback.latencyMs) / 250);
    const assurance = computeAssuranceWeight(feedback.contextFeatures?.assuranceTier);

    const updated = this.ranker.recordOutcome({
      nodeId: feedback.sourceNodeId,
      systemId: feedback.systemId,
      capabilityId: feedback.capabilityId,
      succeeded: feedback.succeeded,
      latencyMs: feedback.latencyMs,
      contentionOccurred: feedback.contentionOccurred,
      contextFeatures: [prior.posteriorSuccessRate, memHeadroom, latencyScore, assurance, 1.0, feedback.succeeded ? 1.0 : 0.2],
    });

    if (feedback.resourceKey) {
      const st = this.resourceStats.get(feedback.resourceKey) ?? { requests: 0, conflicts: 0, avgTtl: 60 };
      st.requests += 1;
      if (feedback.contentionOccurred || !feedback.succeeded) st.conflicts += 1;
      this.resourceStats.set(feedback.resourceKey, st);
    }

    this.patterns.observeEvent(
      feedback.sourceNodeId,
      `${feedback.actionType}:${feedback.succeeded ? 'success' : 'failed'}`
    );

    if (this.deviceProfile !== 'inference_only' && feedback.contextFeatures) {
      if (feedback.actionType === 'peer_sync' || feedback.actionType === 'capability_failover') {
        this.connectivityModel.update(
          this.buildConnectivityFeatures({
            rttMs: feedback.contextFeatures.rttMs ?? feedback.latencyMs,
            consecutiveFailures: feedback.succeeded ? 0 : 2,
            cpuLoadNorm: feedback.contextFeatures.cpuLoadNorm,
            memoryUtilizationPct: feedback.contextFeatures.memoryUtilizationPct,
          }),
          feedback.succeeded ? 0 : 1
        );
      }
      if (feedback.actionType === 'lease_arbitration' || feedback.contentionOccurred !== undefined) {
        this.shortageModel.update(
          this.buildShortageFeatures({
            memoryUtilizationPct: feedback.contextFeatures.memoryUtilizationPct,
            cpuLoadNorm: feedback.contextFeatures.cpuLoadNorm,
            contended: Boolean(feedback.contentionOccurred),
          }),
          feedback.contentionOccurred || !feedback.succeeded ? 1 : 0
        );
      }
    }

    const postRate = updated.alpha / (updated.alpha + updated.beta);
    if (updated.totalSamples >= 3 && postRate < 0.45) {
      this.recordAlert({
        severity: 'warning',
        targetId: `${feedback.sourceNodeId}/${feedback.systemId}`,
        category: 'low_reliability_provider',
        summary: `Provider ${feedback.systemId} (${feedback.capabilityId}) empirical success rate dropped to ${Math.round(postRate * 100)}% over ${updated.totalSamples} outcomes.`,
        recommendedAction: 'SAIE Rank Assigner has deprioritized this provider in favor of higher-reliability peers.',
      });
    }

    await this.persist();
    return {
      recorded: true,
      providerPosteriorSuccessRate: Math.round(postRate * 10000) / 10000,
      totalProviderSamples: updated.totalSamples,
    };
  }

  /**
   * Stage 3 of Continuous Loop: PREDICT connectivity degradation & resource shortages.
   */
  predictNodeRisk(
    nodeId: string,
    override?: Partial<SaieTelemetryObservation>
  ): SaiePredictionReport {
    const obs = { ...(this.latestNodeObservations.get(nodeId) ?? {}), ...(override ?? {}) };
    const connRisk = this.connectivityModel.predictProba(this.buildConnectivityFeatures(obs));
    const shortRisk = this.shortageModel.predictProba(this.buildShortageFeatures(obs));
    const memForecast = this.trends.forecast(`mem:${nodeId}`, obs.memoryUtilizationPct ?? 30);
    const rttForecast = this.trends.forecast(`rtt:${nodeId}`, obs.rttMs ?? 20);

    const maxRisk = Math.max(connRisk, shortRisk);
    const riskLevel: SaiePredictionReport['riskLevel'] =
      maxRisk >= 0.7 ? 'high' : maxRisk >= 0.45 ? 'elevated' : 'nominal';

    let recommendedAdvisoryAction = 'Continue nominal coordination.';
    if (connRisk >= 0.7) {
      recommendedAdvisoryAction =
        'High connectivity degradation risk: pre-stage verified failover peers and prefer local/low-RTT nodes.';
    } else if (shortRisk >= 0.7) {
      recommendedAdvisoryAction =
        'High resource shortage/contention risk: enforce serialized lease queueing and offload workloads to lower-utilization peers.';
    } else if (riskLevel === 'elevated') {
      recommendedAdvisoryAction =
        'Elevated operational pressure: monitor heartbeat RTT and prefer alternate verified providers for new plans.';
    }

    return {
      nodeId,
      evaluatedAt: new Date().toISOString(),
      connectivityDegradationRisk: Math.round(connRisk * 10000) / 10000,
      resourceShortageRisk: Math.round(shortRisk * 10000) / 10000,
      predictedNextMemoryPct: Math.round(Math.max(0, Math.min(100, memForecast.forecastNext)) * 10) / 10,
      predictedNextRttMs: Math.round(Math.max(1, rttForecast.forecastNext) * 10) / 10,
      anomalyDetected: maxRisk >= 0.75,
      anomalyScoreZ: Math.round((maxRisk * 3.5) * 100) / 100,
      riskLevel,
      recommendedAdvisoryAction,
    };
  }

  /**
   * Stage 4 of Continuous Loop: RECOMMEND — SAIE Rank Assigner.
   *
   * Security Boundary Enforcement:
   * - Hard-excludes revoked, suspended, UNAVAILABLE, or unauthorized candidates BEFORE ML scoring.
   * - Integrates learned outcome posteriors, predicted connectivity/shortage risk, capability
   *   verification status, AND SDIM hardware assurance tier + challenge liveness.
   */
  rankCandidates(candidates: SaieCandidateInput[]): SaieRankAssignmentResult {
    const t0 = performance.now();
    const eligible: SaieRankedCandidate[] = [];
    const excluded: SaieRankedCandidate[] = [];

    for (const c of candidates) {
      const sdimWeight = computeAssuranceWeight(c.assuranceTier);
      const hist = this.ranker.getProviderStats(c.nodeId, c.systemId, c.capabilityId);

      // Hard security pre-filter (ML NEVER overrides security, revocation, or authorization!)
      if (c.revoked || c.suspended || !c.authorized || c.verificationStatus === 'UNAVAILABLE') {
        const reason = c.revoked
          ? 'Excluded by SDIM security boundary: node identity is revoked.'
          : c.suspended
            ? 'Excluded by SDIM lifecycle boundary: node is suspended.'
            : !c.authorized
              ? 'Excluded by SecurityEngine boundary: caller lacks authorized capability grants.'
              : 'Excluded by UDCA boundary: capability status is UNAVAILABLE.';
        excluded.push({
          nodeId: c.nodeId,
          systemId: c.systemId,
          capabilityId: c.capabilityId,
          eligible: false,
          excludedReason: reason,
          compositeScore: 0,
          baselineRuleScore: 0,
          predictedAvailability: 0,
          predictedConnectivityRisk: 1,
          predictedResourceShortageRisk: 1,
          historicalSuccessRate: Math.round(hist.posteriorSuccessRate * 1000) / 1000,
          historicalSamples: hist.totalSamples,
          sdimAssuranceWeight: sdimWeight,
          rationale: [reason],
        });
        continue;
      }

      const connRisk = this.connectivityModel.predictProba(
        this.buildConnectivityFeatures({
          rttMs: c.rttMs,
          consecutiveFailures: c.consecutiveFailures,
          cpuLoadNorm: c.cpuLoadNorm,
          memoryUtilizationPct: c.memoryUtilizationPct,
          activeLeaseCount: c.activeLeaseCount,
        })
      );
      const shortRisk = this.shortageModel.predictProba(
        this.buildShortageFeatures({
          memoryUtilizationPct: c.memoryUtilizationPct,
          cpuLoadNorm: c.cpuLoadNorm,
          activeLeaseCount: c.activeLeaseCount,
          contended: (c.contendedResourceCount ?? 0) > 0,
        })
      );

      const predictedAvailability = Math.max(0.01, (1 - connRisk) * (1 - 0.65 * shortRisk));
      const memHeadroom = 1 - Math.min(1, Math.max(0, c.memoryUtilizationPct) / 100);
      const effectiveLatency = c.rttMs ?? hist.emaLatencyMs;
      const latencyScore = 1 / (1 + Math.max(0, effectiveLatency) / 250);
      const verifiedBonus =
        c.verificationStatus === 'VERIFIED' ? 1.0 : c.verificationStatus === 'AVAILABLE' ? 0.65 : 0.35;
      const livenessBoost = c.challengeLivenessVerified ? 1.0 : 0.85;
      const lowFailureStreak = 1 / (1 + (c.consecutiveFailures ?? 0));

      const features = [
        hist.posteriorSuccessRate,
        memHeadroom,
        latencyScore,
        Math.min(1, sdimWeight * livenessBoost),
        verifiedBonus,
        lowFailureStreak,
      ];

      const learnedScore = this.ranker.dotScore(features);
      // Blend learned outcome score with predicted near-term availability (penalizes imminent drops)
      const compositeScore = Math.round((learnedScore * 0.65 + predictedAvailability * 0.35) * 10000) / 10000;

      // Static non-learning baseline score (UDCA v1.1 rule: VERIFIED first, then lowest memory utilization)
      const baselineRuleScore =
        Math.round(((c.verificationStatus === 'VERIFIED' ? 0.6 : 0.25) + memHeadroom * 0.4) * 10000) / 10000;

      const rationale: string[] = [
        `Verification=${c.verificationStatus}`,
        `Outcome posterior=${Math.round(hist.posteriorSuccessRate * 100)}% (n=${hist.totalSamples})`,
        `ConnRisk=${Math.round(connRisk * 100)}%, ShortageRisk=${Math.round(shortRisk * 100)}%`,
        `SDIM=${c.assuranceTier ?? 'tier0_software'}${c.hardwareBacked ? ' (HW-backed)' : ''}${c.challengeLivenessVerified ? ' + challenge-live' : ''}`,
      ];

      eligible.push({
        nodeId: c.nodeId,
        systemId: c.systemId,
        capabilityId: c.capabilityId,
        eligible: true,
        compositeScore,
        baselineRuleScore,
        predictedAvailability: Math.round(predictedAvailability * 10000) / 10000,
        predictedConnectivityRisk: Math.round(connRisk * 10000) / 10000,
        predictedResourceShortageRisk: Math.round(shortRisk * 10000) / 10000,
        historicalSuccessRate: Math.round(hist.posteriorSuccessRate * 10000) / 10000,
        historicalSamples: hist.totalSamples,
        sdimAssuranceWeight: sdimWeight,
        rationale,
      });
    }

    // Strict safety rule: VERIFIED capabilities always rank ahead of unverified when both are healthy,
    // while SAIE compositeScore ranks among verified (and among provisional) candidates.
    eligible.sort((a, b) => {
      const aVer = a.rationale[0] === 'Verification=VERIFIED' ? 0 : 1;
      const bVer = b.rationale[0] === 'Verification=VERIFIED' ? 0 : 1;
      if (aVer !== bVer) return aVer - bVer;
      return b.compositeScore - a.compositeScore;
    });

    const elapsedMs = Math.round((performance.now() - t0) * 1000) / 1000;
    this.inferenceLatenciesMs.push(elapsedMs);
    if (this.inferenceLatenciesMs.length > 200) {
      this.inferenceLatenciesMs = this.inferenceLatenciesMs.slice(-200);
    }
    this.liveCounts.recommendationsServed += 1;

    const top = eligible[0];
    return {
      recommendationId: `saie_rank_${crypto.randomBytes(5).toString('hex')}`,
      evaluatedAt: new Date().toISOString(),
      evaluationMode: 'live_measured',
      inferenceLatencyMs: elapsedMs,
      advisoryOnly: true,
      ranked: eligible,
      excluded,
      optimalCombinationSummary: top
        ? `Recommended ${top.systemId} on ${top.nodeId} (score=${top.compositeScore}, availability=${Math.round(top.predictedAvailability * 100)}%, ${excluded.length} excluded by security boundaries).`
        : `No eligible candidates passed security/availability boundaries (${excluded.length} excluded).`,
    };
  }

  /**
   * Resource Arbitrator Predictive Advisory (NEVER overrides lease ownership or policies).
   */
  recommendResourceArbitration(
    resourceKey: string,
    liveContext: { activeLeases: number; queueDepth: number; memoryUtilizationPct?: number }
  ): SaieResourceArbitrationAdvisory {
    const stats = this.resourceStats.get(resourceKey) ?? { requests: 0, conflicts: 0, avgTtl: 120 };
    const conflictRate = stats.requests > 0 ? stats.conflicts / stats.requests : 0;
    const risk = this.shortageModel.predictProba(
      this.buildShortageFeatures({
        memoryUtilizationPct: liveContext.memoryUtilizationPct ?? 40,
        activeLeaseCount: liveContext.activeLeases,
        queueDepth: liveContext.queueDepth,
        contended: conflictRate > 0.25 || liveContext.queueDepth > 0,
      })
    );

    let recommendedPolicy: 'shared' | 'serialized' | 'exclusive_reject' = 'shared';
    let recommendedTtlSeconds = 180;
    let rationale = 'Low historical contention; shared concurrent access is safe.';

    if (risk >= 0.7 || conflictRate >= 0.5) {
      recommendedPolicy = 'serialized';
      recommendedTtlSeconds = 45;
      rationale = `High predicted contention (${Math.round(risk * 100)}%, historical conflict rate ${Math.round(conflictRate * 100)}%) — recommend serialized priority queue with shorter 45s TTL to improve turnover.`;
    } else if (risk >= 0.45 || liveContext.queueDepth > 0) {
      recommendedPolicy = 'serialized';
      recommendedTtlSeconds = 90;
      rationale = `Moderate contention pressure (${Math.round(risk * 100)}%) — serialized queueing avoids starvation without rejecting bursts.`;
    }

    return {
      resourceKey,
      evaluatedAt: new Date().toISOString(),
      predictedContentionRisk: Math.round(risk * 10000) / 10000,
      observedConflictRate: Math.round(conflictRate * 10000) / 10000,
      recommendedPolicy,
      recommendedTtlSeconds,
      advisoryOnly: true,
      rationale,
    };
  }

  // --- Privacy-Preserving Federated Learning Across Verified Enrolled Peers ---

  exportFederatedUpdate(localNodeId: string): SaieFederatedUpdatePayload {
    const conn = this.connectivityModel.exportState();
    const sh = this.shortageModel.exportState();
    return {
      updateId: `saie_fed_${crypto.randomBytes(6).toString('hex')}`,
      peerNodeId: localNodeId,
      deviceProfile: this.deviceProfile,
      sampleCount: Math.max(1, conn.samples + sh.samples),
      baseModelVersion: this.activeVersionId,
      connectivityWeights: conn.weights,
      connectivityBias: conn.bias,
      shortageWeights: sh.weights,
      shortageBias: sh.bias,
      capturedAt: new Date().toISOString(),
    };
  }

  async aggregateFederatedUpdates(
    updates: SaieFederatedUpdatePayload[],
    isTrustedEnrolledPeer: (nodeId: string) => { allowed: boolean; reason?: string }
  ): Promise<SaieFederatedAggregationResult> {
    const rejectedUpdates: Array<{ peerNodeId: string; reason: string }> = [];
    const trusted: SaieFederatedUpdatePayload[] = [];

    for (const u of updates) {
      const trustCheck = isTrustedEnrolledPeer(u.peerNodeId);
      if (!trustCheck.allowed) {
        const reason = trustCheck.reason ?? 'Peer is not enrolled or is revoked.';
        rejectedUpdates.push({ peerNodeId: u.peerNodeId, reason });
        this.recordPoisoningRejection(u.peerNodeId, 'byzantine_federated_update', reason);
        continue;
      }
      if (u.deviceProfile === 'inference_only') {
        rejectedUpdates.push({
          peerNodeId: u.peerNodeId,
          reason: 'Inference-only edge device does not contribute training gradients.',
        });
        continue;
      }
      trusted.push(u);
    }

    const connAgg = aggregateFederatedWeights({
      baseWeights: this.connectivityModel.weights,
      baseBias: this.connectivityModel.bias,
      updates: trusted.map((u) => ({
        peerNodeId: u.peerNodeId,
        sampleCount: u.sampleCount,
        weights: u.connectivityWeights,
        bias: u.connectivityBias,
      })),
    });

    const shortAgg = aggregateFederatedWeights({
      baseWeights: this.shortageModel.weights,
      baseBias: this.shortageModel.bias,
      updates: trusted.map((u) => ({
        peerNodeId: u.peerNodeId,
        sampleCount: u.sampleCount,
        weights: u.shortageWeights,
        bias: u.shortageBias,
      })),
    });

    for (const r of [...connAgg.rejected, ...shortAgg.rejected]) {
      rejectedUpdates.push(r);
      this.recordPoisoningRejection(r.peerNodeId, 'byzantine_federated_update', r.reason);
    }

    const acceptedSet = new Set(connAgg.acceptedPeerIds.filter((id) => shortAgg.acceptedPeerIds.includes(id)));
    const acceptedPeers = Array.from(acceptedSet);
    let newModelVersionId: string | null = null;

    if (acceptedPeers.length > 0) {
      this.connectivityModel.loadState({
        weights: connAgg.aggregatedWeights,
        bias: connAgg.aggregatedBias,
      });
      this.shortageModel.loadState({
        weights: shortAgg.aggregatedWeights,
        bias: shortAgg.aggregatedBias,
      });
      const snap = await this.createModelSnapshot(
        `Federated aggregation round across ${acceptedPeers.length} verified peer(s)`,
        true
      );
      newModelVersionId = snap.versionId;
    } else {
      await this.persist();
    }

    return {
      roundId: `saie_fedrnd_${crypto.randomBytes(5).toString('hex')}`,
      executedAt: new Date().toISOString(),
      acceptedPeers,
      rejectedUpdates,
      newModelVersionId,
      byzantineGuardTriggered: connAgg.byzantineGuardTriggered || shortAgg.byzantineGuardTriggered,
      summary:
        acceptedPeers.length > 0
          ? `Aggregated weights from ${acceptedPeers.length} verified peer(s); blocked ${rejectedUpdates.length} untrusted/poisoned update(s).`
          : `Zero peer updates accepted (${rejectedUpdates.length} rejected by trust/Byzantine guards); active model unchanged.`,
    };
  }

  // --- Model Governance: Validation, Versioning & Instant Rollback ---

  validateCurrentModel(): SaieModelValidationReport {
    const connM = this.connectivityModel.getMetrics();
    const shM = this.shortageModel.getMetrics();
    const totalSamples = connM.samples + shM.samples;

    // Evaluate against a small deterministic sanity holdout to detect weight corruption / NaN / inversion
    const healthyConnRisk = this.connectivityModel.predictProba([0.05, 0, 0.1, 0.2, 0.1]);
    const failingConnRisk = this.connectivityModel.predictProba([1.8, 2.0, 0.9, 0.92, 1.0]);
    const healthyShortRisk = this.shortageModel.predictProba([0.2, 0.1, 0.1, 0, 0]);
    const overloadedShortRisk = this.shortageModel.predictProba([0.95, 1.2, 1.5, 1.5, 1]);

    const monotonicSanity = failingConnRisk > healthyConnRisk && overloadedShortRisk > healthyShortRisk;
    const weightsFinite =
      this.connectivityModel.weights.every(Number.isFinite) &&
      this.shortageModel.weights.every(Number.isFinite);

    const avgAcc =
      totalSamples > 0
        ? (connM.accuracy * connM.samples + shM.accuracy * shM.samples) / totalSamples
        : 0.75;
    const avgBrier =
      totalSamples > 0
        ? (connM.brierScore * connM.samples + shM.brierScore * shM.samples) / totalSamples
        : 0.2;

    const passed = weightsFinite && monotonicSanity && (totalSamples < 10 || avgAcc >= 0.55);

    return {
      validatedAt: new Date().toISOString(),
      passed,
      prequentialAccuracy: Math.round(avgAcc * 10000) / 10000,
      brierScore: Math.round(avgBrier * 10000) / 10000,
      sampleCount: totalSamples,
      reason: passed
        ? `Validation passed (monotonic risk separation verified, prequential accuracy=${Math.round(avgAcc * 100)}%, Brier=${avgBrier.toFixed(3)}).`
        : !weightsFinite
          ? 'Validation failed: non-finite model weights detected.'
          : !monotonicSanity
            ? 'Validation failed: model risk predictions inverted on holdout sanity probes.'
            : `Validation failed: prequential accuracy (${Math.round(avgAcc * 100)}%) below 55% governance threshold.`,
    };
  }

  async createModelSnapshot(reason: string, forceGenesis = false): Promise<SaieModelVersionSnapshot> {
    const validationReport = this.validateCurrentModel();
    if (!validationReport.passed && !forceGenesis) {
      throw new Error(`Model snapshot rejected by governance gate: ${validationReport.reason}`);
    }

    const versionId = `saie_v${this.versions.size + 1}_${crypto.randomBytes(4).toString('hex')}`;
    for (const v of this.versions.values()) {
      v.active = false;
      await this.storage.set(SAIE_VERSIONS_NS, v.versionId, v);
    }

    const snap: SaieModelVersionSnapshot = {
      versionId,
      createdAt: new Date().toISOString(),
      reason,
      active: true,
      validated: validationReport.passed,
      validationReport,
      weights: {
        connectivity: {
          weights: [...this.connectivityModel.weights],
          bias: this.connectivityModel.bias,
          samples: this.connectivityModel.samples,
        },
        shortage: {
          weights: [...this.shortageModel.weights],
          bias: this.shortageModel.bias,
          samples: this.shortageModel.samples,
        },
        rankerRewardWeights: [...this.ranker.rewardWeights],
      },
    };

    this.versions.set(versionId, snap);
    this.activeVersionId = versionId;
    await this.storage.set(SAIE_VERSIONS_NS, versionId, snap);
    await this.persist();
    return snap;
  }

  async rollbackToVersion(versionId: string): Promise<SaieModelVersionSnapshot> {
    const target = this.versions.get(versionId);
    if (!target) {
      throw new Error(`SAIE model version "${versionId}" not found.`);
    }

    this.connectivityModel.loadState(target.weights.connectivity);
    this.shortageModel.loadState(target.weights.shortage);
    this.ranker.loadState({ rewardWeights: target.weights.rankerRewardWeights });

    for (const v of this.versions.values()) {
      v.active = v.versionId === versionId;
      await this.storage.set(SAIE_VERSIONS_NS, v.versionId, v);
    }
    this.activeVersionId = versionId;
    await this.persist();
    return target;
  }

  listModelVersions(): SaieModelVersionSnapshot[] {
    return Array.from(this.versions.values()).sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  /**
   * Controlled, Reproducible Baseline-vs-SAIE Evaluation Benchmark.
   * Runs inside an isolated sandbox instance so live production model weights are NEVER polluted.
   * Explicitly labeled `evaluationMode: 'controlled_benchmark'` to keep simulated evaluation
   * strictly separate from `live_measured` operational telemetry.
   */
  async runBaselineComparisonBenchmark(episodes = 120): Promise<SaieBenchmarkMetrics> {
    const count = Math.max(40, Math.min(500, episodes));
    const sandbox = new AdaptiveIntelligenceEngine(new MemoryStorageAdapter(), {
      deviceProfile: 'full_trainer',
    });
    await sandbox.hydrate();

    // Deterministic PRNG (LCG) for reproducible evaluation
    let seed = 0x505c_a1e;
    const rand = () => {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      return seed / 0x100000000;
    };

    // Three heterogeneous peers:
    // - node.flaky: LOW memory (22%) so static rule picks it FIRST, but suffers high RTT & 72% hidden drop rate!
    // - node.steady: MEDIUM memory (48%), hardware-backed Tier 3, 96% reliability, low contention.
    // - node.contended: LOW-MID memory (32%), high lease contention (65% conflict rate).
    let basePredCorrect = 0;
    let saiePredCorrect = 0;
    let baseSuccesses = 0;
    let saieSuccesses = 0;
    let baseConflicts = 0;
    let saieConflicts = 0;
    let baseOptimalFailover = 0;
    let saieOptimalFailover = 0;
    const infLatencies: number[] = [];
    const trainDurationsUs: number[] = [];

    for (let ep = 0; ep < count; ep++) {
      const flakyRtt = 280 + rand() * 340;
      const steadyRtt = 18 + rand() * 30;
      const contendedRtt = 65 + rand() * 80;

      const flakyFails = rand() < 0.72;
      const steadyFails = rand() < 0.04;
      const contendedConflict = rand() < 0.65;
      const contendedFails = contendedConflict && rand() < 0.55;

      const candidates: SaieCandidateInput[] = [
        {
          nodeId: 'bench.node.flaky',
          systemId: 'sys.flaky',
          capabilityId: 'cap.compute.exec',
          verificationStatus: 'VERIFIED',
          authorized: true,
          memoryUtilizationPct: 22 + rand() * 6,
          cpuLoadNorm: 0.3,
          rttMs: flakyRtt,
          consecutiveFailures: flakyFails ? 2 : 0,
          activeLeaseCount: 1,
          assuranceTier: 'tier0_software',
          hardwareBacked: false,
        },
        {
          nodeId: 'bench.node.contended',
          systemId: 'sys.contended',
          capabilityId: 'cap.compute.exec',
          verificationStatus: 'VERIFIED',
          authorized: true,
          memoryUtilizationPct: 32 + rand() * 8,
          cpuLoadNorm: 0.55,
          rttMs: contendedRtt,
          consecutiveFailures: 0,
          activeLeaseCount: 5,
          contendedResourceCount: contendedConflict ? 2 : 0,
          assuranceTier: 'tier1_os_protected',
          hardwareBacked: false,
        },
        {
          nodeId: 'bench.node.steady',
          systemId: 'sys.steady',
          capabilityId: 'cap.compute.exec',
          verificationStatus: 'VERIFIED',
          authorized: true,
          memoryUtilizationPct: 48 + rand() * 8,
          cpuLoadNorm: 0.35,
          rttMs: steadyRtt,
          consecutiveFailures: 0,
          activeLeaseCount: 1,
          assuranceTier: 'tier3_secure_element',
          hardwareBacked: true,
          challengeLivenessVerified: true,
        },
      ];

      // 1. Prediction accuracy test on flaky node degradation
      const actualDegraded = flakyFails;
      // Static baseline rule only flags degradation when memory >= 85%
      const baselinePredDegraded = candidates[0].memoryUtilizationPct >= 85;
      const saiePred = sandbox.predictNodeRisk('bench.node.flaky', {
        rttMs: flakyRtt,
        consecutiveFailures: flakyFails ? 2 : 0,
        memoryUtilizationPct: candidates[0].memoryUtilizationPct,
      });
      const saiePredDegraded = saiePred.connectivityDegradationRisk >= 0.5;

      // Measure post-warmup (last 75% of episodes)
      const isEvalPhase = ep >= Math.floor(count * 0.25);
      if (isEvalPhase) {
        if (baselinePredDegraded === actualDegraded) basePredCorrect += 1;
        if (saiePredDegraded === actualDegraded) saiePredCorrect += 1;
      }

      // 2. Candidate ranking & failover pick comparison
      const tInf0 = performance.now();
      const saieRanking = sandbox.rankCandidates(candidates);
      infLatencies.push(performance.now() - tInf0);

      // Static baseline sorts VERIFIED first, then lowest memoryUtilizationPct -> always picks bench.node.flaky!
      const baselinePick = [...candidates].sort((a, b) => a.memoryUtilizationPct - b.memoryUtilizationPct)[0];
      const saiePick = saieRanking.ranked[0];

      const outcomeFor = (nodeId: string) => {
        if (nodeId === 'bench.node.flaky') return { ok: !flakyFails, conflict: false, latency: flakyRtt };
        if (nodeId === 'bench.node.contended') return { ok: !contendedFails, conflict: contendedConflict, latency: contendedRtt };
        return { ok: !steadyFails, conflict: false, latency: steadyRtt };
      };

      const baseOut = outcomeFor(baselinePick.nodeId);
      const saieOut = outcomeFor(saiePick.nodeId);

      if (isEvalPhase) {
        if (baseOut.ok) baseSuccesses += 1;
        if (saieOut.ok) saieSuccesses += 1;
        if (baseOut.conflict) baseConflicts += 1;
        if (saieOut.conflict) saieConflicts += 1;
        if (baselinePick.nodeId === 'bench.node.steady') baseOptimalFailover += 1;
        if (saiePick.nodeId === 'bench.node.steady') saieOptimalFailover += 1;
      }

      // 3. Feed measured operational outcomes back into SAIE sandbox (Observe -> Measure -> Improve)
      const tTrain0 = performance.now();
      await sandbox.observeTelemetry({
        sourceNodeId: 'bench.node.flaky',
        sourceAuthenticated: true,
        rttMs: flakyRtt,
        memoryUtilizationPct: candidates[0].memoryUtilizationPct,
        consecutiveFailures: flakyFails ? 2 : 0,
        connectivityDegraded: flakyFails,
        resourceShortage: false,
      });
      await sandbox.observeTelemetry({
        sourceNodeId: 'bench.node.contended',
        sourceAuthenticated: true,
        rttMs: contendedRtt,
        memoryUtilizationPct: candidates[1].memoryUtilizationPct,
        activeLeaseCount: 5,
        queueDepth: contendedConflict ? 3 : 0,
        contended: contendedConflict,
        resourceShortage: contendedConflict,
      });
      await sandbox.recordOutcomeFeedback({
        actorId: 'benchmark.harness',
        sourceNodeId: saiePick.nodeId,
        systemId: saiePick.systemId,
        capabilityId: saiePick.capabilityId,
        actionType: 'capability_failover',
        succeeded: saieOut.ok,
        latencyMs: saieOut.latency,
        contentionOccurred: saieOut.conflict,
        contextFeatures: {
          rttMs: saieOut.latency,
          memoryUtilizationPct: candidates.find((c) => c.nodeId === saiePick.nodeId)?.memoryUtilizationPct,
          assuranceTier: candidates.find((c) => c.nodeId === saiePick.nodeId)?.assuranceTier,
        },
      });
      // Also feed exploration feedback during warmup so all three peers have observed outcomes
      if (!isEvalPhase) {
        for (const cand of candidates) {
          const out = outcomeFor(cand.nodeId);
          await sandbox.recordOutcomeFeedback({
            actorId: 'benchmark.harness',
            sourceNodeId: cand.nodeId,
            systemId: cand.systemId,
            capabilityId: cand.capabilityId,
            actionType: 'orchestration_step',
            succeeded: out.ok,
            latencyMs: out.latency,
            contentionOccurred: out.conflict,
            contextFeatures: {
              rttMs: out.latency,
              memoryUtilizationPct: cand.memoryUtilizationPct,
              assuranceTier: cand.assuranceTier,
            },
          });
        }
      }
      trainDurationsUs.push((performance.now() - tTrain0) * 1000);
    }

    const evalCount = count - Math.floor(count * 0.25);
    const pct = (n: number) => Math.round((n / Math.max(1, evalCount)) * 1000) / 10;
    const basePredPct = pct(basePredCorrect);
    const saiePredPct = pct(saiePredCorrect);
    const baseSuccPct = pct(baseSuccesses);
    const saieSuccPct = pct(saieSuccesses);
    const baseConfPct = pct(baseConflicts);
    const saieConfPct = pct(saieConflicts);
    const baseOptPct = pct(baseOptimalFailover);
    const saieOptPct = pct(saieOptimalFailover);

    const avgInf =
      Math.round((infLatencies.reduce((s, v) => s + v, 0) / Math.max(1, infLatencies.length)) * 1000) / 1000;
    const avgTrainUs =
      Math.round((trainDurationsUs.reduce((s, v) => s + v, 0) / Math.max(1, trainDurationsUs.length)) * 10) / 10;
    const estimatedModelMemoryKb =
      Math.round((Buffer.byteLength(JSON.stringify(sandbox.getOverviewSnapshot()), 'utf8') / 1024) * 10) / 10;

    const metrics: SaieBenchmarkMetrics = {
      evaluationMode: 'controlled_benchmark',
      executedAt: new Date().toISOString(),
      scenarioDescription:
        'Controlled 3-peer heterogeneous coordination benchmark comparing static rule-based failover (lowest memory) vs. SAIE online learning + SDIM assurance ranking under hidden latency degradation & resource contention.',
      episodes: count,
      predictionAccuracy: {
        baselineRulePct: basePredPct,
        saieLearnedPct: saiePredPct,
        deltaPct: Math.round((saiePredPct - basePredPct) * 10) / 10,
      },
      coordinationEfficiency: {
        baselineSuccessRatePct: baseSuccPct,
        saieSuccessRatePct: saieSuccPct,
        deltaPct: Math.round((saieSuccPct - baseSuccPct) * 10) / 10,
      },
      resourceContentionAvoidance: {
        baselineConflictRatePct: baseConfPct,
        saieConflictRatePct: saieConfPct,
        reductionPct: Math.round((baseConfPct - saieConfPct) * 10) / 10,
      },
      failoverRecoveryQuality: {
        baselineOptimalPickPct: baseOptPct,
        saieOptimalPickPct: saieOptPct,
        deltaPct: Math.round((saieOptPct - baseOptPct) * 10) / 10,
      },
      latencyAndOverhead: {
        inferenceAvgMs: avgInf,
        inferenceP50Ms: percentile(infLatencies, 0.5),
        inferenceP95Ms: percentile(infLatencies, 0.95),
        trainingStepAvgUs: avgTrainUs,
        estimatedModelMemoryKb,
      },
    };

    this.lastBenchmark = metrics;
    await this.persist();
    return metrics;
  }

  /**
   * Computes honest empirical continuous-learning effectiveness metrics strictly
   * from real recorded live operational outcomes (never fabricated or synthetic).
   */
  getLearningEffectivenessMetrics(): SaieLearningEffectivenessMetrics {
    const total = this.outcomeHistory.length;
    if (total < 6) {
      return {
        evaluationMode: 'live_measured',
        status: 'insufficient_live_samples',
        totalVerifiedOutcomes: total,
        windowSizeEachHalf: Math.floor(total / 2),
        earlyWindowSuccessRatePct: null,
        recentWindowSuccessRatePct: null,
        successRateDeltaPct: null,
        earlyWindowAvgLatencyMs: null,
        recentWindowAvgLatencyMs: null,
        latencyDeltaMs: null,
        earlyWindowContentionRatePct: null,
        recentWindowContentionRatePct: null,
        contentionDeltaPct: null,
        summary: `Awaiting at least 6 live verified operational outcomes to measure rolling adaptation delta (${total}/6 recorded).`,
      };
    }

    const half = Math.floor(total / 2);
    const early = this.outcomeHistory.slice(0, half);
    const recent = this.outcomeHistory.slice(total - half);

    const calc = (arr: typeof early) => {
      const succPct = Math.round((arr.filter((x) => x.succeeded).length / arr.length) * 1000) / 10;
      const avgLat = Math.round((arr.reduce((s, x) => s + x.latencyMs, 0) / arr.length) * 10) / 10;
      const contPct = Math.round((arr.filter((x) => x.contended).length / arr.length) * 1000) / 10;
      return { succPct, avgLat, contPct };
    };

    const e = calc(early);
    const r = calc(recent);
    const succDelta = Math.round((r.succPct - e.succPct) * 10) / 10;
    const latDelta = Math.round((r.avgLat - e.avgLat) * 10) / 10;
    const contDelta = Math.round((r.contPct - e.contPct) * 10) / 10;

    return {
      evaluationMode: 'live_measured',
      status: 'measured',
      totalVerifiedOutcomes: total,
      windowSizeEachHalf: half,
      earlyWindowSuccessRatePct: e.succPct,
      recentWindowSuccessRatePct: r.succPct,
      successRateDeltaPct: succDelta,
      earlyWindowAvgLatencyMs: e.avgLat,
      recentWindowAvgLatencyMs: r.avgLat,
      latencyDeltaMs: latDelta,
      earlyWindowContentionRatePct: e.contPct,
      recentWindowContentionRatePct: r.contPct,
      contentionDeltaPct: contDelta,
      summary: `Measured across ${total} live outcomes (early ${half} vs recent ${half}): success ${e.succPct}% -> ${r.succPct}% (${succDelta >= 0 ? '+' : ''}${succDelta}%), avg latency ${e.avgLat}ms -> ${r.avgLat}ms (${latDelta >= 0 ? '+' : ''}${latDelta}ms).`,
    };
  }

  getOverviewSnapshot() {
    const connMetrics = this.connectivityModel.getMetrics();
    const shortMetrics = this.shortageModel.getMetrics();
    const validation = this.validateCurrentModel();
    const predictions = Array.from(this.latestNodeObservations.keys()).map((nodeId) =>
      this.predictNodeRisk(nodeId)
    );
    const resourceAdvisories = Array.from(this.resourceStats.keys()).map((resourceKey) =>
      this.recommendResourceArbitration(resourceKey, { activeLeases: 1, queueDepth: 0 })
    );

    const avgLatencyMs =
      this.inferenceLatenciesMs.length > 0
        ? Math.round(
            (this.inferenceLatenciesMs.reduce((s, v) => s + v, 0) / this.inferenceLatenciesMs.length) * 1000
          ) / 1000
        : 0;

    return {
      architecture: 'SoSC Adaptive Intelligence Engine (SAIE)',
      saieVersion: SAIE_SPEC_VERSION,
      evaluationMode: 'live_measured' as const,
      deviceProfile: this.deviceProfile,
      activeVersionId: this.activeVersionId,
      securityBoundaryPolicy: this.securityPolicy,
      liveTelemetry: {
        ...this.liveCounts,
        liveSuccessRatePct:
          this.liveCounts.feedbackRecorded > 0
            ? Math.round((this.liveCounts.successfulOutcomes / this.liveCounts.feedbackRecorded) * 1000) / 10
            : null,
        inferenceAvgMs: avgLatencyMs,
        inferenceP50Ms: percentile(this.inferenceLatenciesMs, 0.5),
        inferenceP95Ms: percentile(this.inferenceLatenciesMs, 0.95),
      },
      learningEffectiveness: this.getLearningEffectivenessMetrics(),
      models: {
        connectivityDegradation: connMetrics,
        resourceShortage: shortMetrics,
        rankerRewardWeights: [...this.ranker.rewardWeights],
        governanceValidation: validation,
      },
      predictions,
      resourceAdvisories,
      recurringPatterns: this.patterns.listRecurringPatterns(2, 15),
      alerts: this.alerts.slice(0, 25),
      poisoningRejections: this.poisoningLog.slice(0, 25),
      modelVersions: this.listModelVersions(),
      lastControlledBenchmark: this.lastBenchmark,
    };
  }
}
