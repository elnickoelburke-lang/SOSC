import {
  SaieFederatedUpdatePayload,
  SaieRecurringPattern,
} from './types.js';

function clamp(v: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, v));
}

function sigmoid(z: number): number {
  const safe = clamp(z, -20, 20);
  return 1 / (1 + Math.exp(-safe));
}

function l2Norm(vec: number[]): number {
  let sum = 0;
  for (let i = 0; i < vec.length; i++) sum += vec[i] * vec[i];
  return Math.sqrt(sum);
}

function cosineSimilarity(a: number[], b: number[]): number {
  if (a.length !== b.length || a.length === 0) return 0;
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    na += a[i] * a[i];
    nb += b[i] * b[i];
  }
  const denom = Math.sqrt(na) * Math.sqrt(nb);
  if (denom < 1e-9) return 1; // Neutral when base vector is zero
  return dot / denom;
}

/**
 * Pure-TypeScript L2-regularized Online Logistic Regression with gradient clipping,
 * bounded feature norms, and prequential accuracy / Brier score monitoring.
 * Zero external ML libraries; sub-millisecond inference on edge/IoT/mobile/server runtimes.
 */
export class OnlineLogisticModel {
  weights: number[];
  bias: number;
  samples = 0;
  private correctCount = 0;
  private brierSum = 0;
  private readonly learningRate: number;
  private readonly l2Lambda: number;
  private readonly maxWeightNorm: number;

  constructor(
    dim: number,
    options: { learningRate?: number; l2Lambda?: number; maxWeightNorm?: number; initialWeights?: number[]; initialBias?: number } = {}
  ) {
    this.weights = options.initialWeights ? [...options.initialWeights] : new Array(dim).fill(0);
    this.bias = options.initialBias ?? -0.5;
    this.learningRate = options.learningRate ?? 0.18;
    this.l2Lambda = options.l2Lambda ?? 0.002;
    this.maxWeightNorm = options.maxWeightNorm ?? 6.0;
  }

  predictProba(rawFeatures: number[]): number {
    const x = this.clipFeatures(rawFeatures);
    let z = this.bias;
    for (let i = 0; i < this.weights.length; i++) {
      z += this.weights[i] * (x[i] ?? 0);
    }
    return sigmoid(z);
  }

  private clipFeatures(features: number[]): number[] {
    return features.map((f) => (Number.isFinite(f) ? clamp(f, -5, 5) : 0));
  }

  /**
   * Prequential online update (predict first, measure error, then step with clipped gradient).
   */
  update(rawFeatures: number[], label: 0 | 1): { predicted: number; brierError: number; correct: boolean } {
    const x = this.clipFeatures(rawFeatures);
    const pred = this.predictProba(x);
    const err = pred - label;
    const brierError = err * err;
    const correct = (pred >= 0.5 ? 1 : 0) === label;

    this.samples += 1;
    if (correct) this.correctCount += 1;
    this.brierSum += brierError;

    // Decaying learning rate with steady floor for continuous adaptation to drift
    const lr = this.learningRate / (1 + 0.003 * Math.min(this.samples, 500));

    for (let i = 0; i < this.weights.length; i++) {
      const grad = clamp(err * (x[i] ?? 0) + this.l2Lambda * this.weights[i], -1.0, 1.0);
      this.weights[i] -= lr * grad;
    }
    this.bias = clamp(this.bias - lr * clamp(err, -1.0, 1.0), -6, 6);

    // Enforce bounded L2 norm against data poisoning / gradient explosion
    const norm = l2Norm(this.weights);
    if (norm > this.maxWeightNorm) {
      const scale = this.maxWeightNorm / norm;
      for (let i = 0; i < this.weights.length; i++) {
        this.weights[i] *= scale;
      }
    }

    return { predicted: pred, brierError, correct };
  }

  getMetrics(): { samples: number; accuracy: number; brierScore: number } {
    if (this.samples === 0) {
      return { samples: 0, accuracy: 0, brierScore: 0.25 };
    }
    return {
      samples: this.samples,
      accuracy: Math.round((this.correctCount / this.samples) * 10000) / 10000,
      brierScore: Math.round((this.brierSum / this.samples) * 10000) / 10000,
    };
  }

  exportState() {
    return {
      weights: [...this.weights],
      bias: this.bias,
      samples: this.samples,
      correctCount: this.correctCount,
      brierSum: this.brierSum,
    };
  }

  loadState(state: {
    weights: number[];
    bias: number;
    samples?: number;
    correctCount?: number;
    brierSum?: number;
  }): void {
    if (Array.isArray(state.weights) && state.weights.length === this.weights.length) {
      this.weights = state.weights.map((w) => (Number.isFinite(w) ? clamp(w, -6, 6) : 0));
    }
    if (typeof state.bias === 'number' && Number.isFinite(state.bias)) {
      this.bias = clamp(state.bias, -6, 6);
    }
    if (typeof state.samples === 'number') this.samples = Math.max(0, state.samples);
    if (typeof state.correctCount === 'number') this.correctCount = Math.max(0, state.correctCount);
    if (typeof state.brierSum === 'number') this.brierSum = Math.max(0, state.brierSum);
  }
}

export interface ProviderOutcomeStats {
  key: string; // `${nodeId}::${systemId}::${capabilityId}`
  alpha: number; // Beta posterior successes (with decay)
  beta: number; // Beta posterior failures (with decay)
  emaLatencyMs: number;
  totalSamples: number;
  lastUpdatedAt: string;
}

/**
 * Contextual Outcome Ranker (Rank Assigner ML Core).
 * Combines recency-decayed Beta-Binomial outcome posteriors with online linear reward regression
 * so successful outcomes raise suitability scores and failures/timeouts/contention lower them.
 */
export class ContextualOutcomeRanker {
  private stats = new Map<string, ProviderOutcomeStats>();
  // Learned weights for [posteriorReliability, lowMemHeadroom, lowLatency, sdimAssurance, verifiedBonus, lowFailureStreak]
  rewardWeights: number[] = [0.42, 0.16, 0.14, 0.12, 0.10, 0.06];
  private readonly decay = 0.96;

  recordOutcome(params: {
    nodeId: string;
    systemId: string;
    capabilityId: string;
    succeeded: boolean;
    latencyMs: number;
    contentionOccurred?: boolean;
    contextFeatures?: number[];
  }): ProviderOutcomeStats {
    const key = `${params.nodeId}::${params.systemId}::${params.capabilityId}`;
    const existing = this.stats.get(key) ?? {
      key,
      alpha: 1.5, // Weak informative prior
      beta: 1.5,
      emaLatencyMs: 80,
      totalSamples: 0,
      lastUpdatedAt: new Date().toISOString(),
    };

    // Exponential recency decay so stale historical performance yields to recent reality
    existing.alpha = 1.0 + (existing.alpha - 1.0) * this.decay;
    existing.beta = 1.0 + (existing.beta - 1.0) * this.decay;

    if (params.succeeded && !params.contentionOccurred) {
      existing.alpha += 1.0;
    } else if (params.succeeded && params.contentionOccurred) {
      // Partial reward when operation worked but suffered contention inefficiency
      existing.alpha += 0.55;
      existing.beta += 0.45;
    } else {
      // Explicit penalty for unsuccessful outcome
      existing.beta += 1.35;
    }

    const safeLatency = clamp(Number.isFinite(params.latencyMs) ? params.latencyMs : 100, 1, 10_000);
    existing.emaLatencyMs =
      existing.totalSamples === 0 ? safeLatency : existing.emaLatencyMs * 0.75 + safeLatency * 0.25;
    existing.totalSamples += 1;
    existing.lastUpdatedAt = new Date().toISOString();

    this.stats.set(key, existing);

    // Online reward weight adaptation (projected onto non-negative simplex)
    if (params.contextFeatures && params.contextFeatures.length === this.rewardWeights.length) {
      const targetReward = params.succeeded ? (params.contentionOccurred ? 0.6 : 1.0) : 0.0;
      const pred = this.dotScore(params.contextFeatures);
      const err = pred - targetReward;
      const lr = 0.05;
      for (let i = 0; i < this.rewardWeights.length; i++) {
        this.rewardWeights[i] = clamp(
          this.rewardWeights[i] - lr * clamp(err * params.contextFeatures[i], -0.25, 0.25),
          0.03,
          0.75
        );
      }
      this.normalizeWeights();
    }

    return { ...existing };
  }

  private normalizeWeights(): void {
    const sum = this.rewardWeights.reduce((acc, w) => acc + w, 0);
    if (sum > 0) {
      this.rewardWeights = this.rewardWeights.map((w) => Math.round((w / sum) * 10000) / 10000);
    }
  }

  dotScore(features: number[]): number {
    let score = 0;
    for (let i = 0; i < this.rewardWeights.length; i++) {
      score += this.rewardWeights[i] * clamp(features[i] ?? 0, 0, 1);
    }
    return clamp(score, 0, 1);
  }

  getProviderStats(nodeId: string, systemId: string, capabilityId: string): {
    posteriorSuccessRate: number;
    emaLatencyMs: number;
    totalSamples: number;
  } {
    const key = `${nodeId}::${systemId}::${capabilityId}`;
    const s = this.stats.get(key);
    if (!s) {
      return { posteriorSuccessRate: 0.5, emaLatencyMs: 80, totalSamples: 0 };
    }
    return {
      posteriorSuccessRate: s.alpha / (s.alpha + s.beta),
      emaLatencyMs: s.emaLatencyMs,
      totalSamples: s.totalSamples,
    };
  }

  exportState() {
    return {
      rewardWeights: [...this.rewardWeights],
      providers: Array.from(this.stats.values()),
    };
  }

  loadState(state: { rewardWeights?: number[]; providers?: ProviderOutcomeStats[] }): void {
    if (Array.isArray(state.rewardWeights) && state.rewardWeights.length === this.rewardWeights.length) {
      this.rewardWeights = state.rewardWeights.map((w) => (Number.isFinite(w) ? clamp(w, 0.03, 0.75) : 0.1));
      this.normalizeWeights();
    }
    if (Array.isArray(state.providers)) {
      this.stats.clear();
      for (const p of state.providers) {
        if (p?.key) this.stats.set(p.key, p);
      }
    }
  }
}

export interface SeriesTrendState {
  level: number;
  trend: number;
  ewmaMean: number;
  ewmaVar: number;
  count: number;
}

/**
 * Holt's Double Exponential Smoothing + EWMA Z-Score Anomaly Detector.
 * Forecasts near-term memory/RTT trajectories and catches sudden degradation spikes.
 */
export class HoltTrendAnomalyDetector {
  private series = new Map<string, SeriesTrendState>();
  private readonly alpha = 0.35;
  private readonly beta = 0.2;

  observe(seriesKey: string, value: number): {
    forecastNext: number;
    zScore: number;
    isAnomaly: boolean;
  } {
    const v = Number.isFinite(value) ? value : 0;
    const prev = this.series.get(seriesKey);
    if (!prev) {
      this.series.set(seriesKey, {
        level: v,
        trend: 0,
        ewmaMean: v,
        ewmaVar: 1,
        count: 1,
      });
      return { forecastNext: v, zScore: 0, isAnomaly: false };
    }

    const std = Math.sqrt(Math.max(prev.ewmaVar, 1e-4));
    const zScore = prev.count >= 4 ? (v - prev.ewmaMean) / std : 0;
    const isAnomaly = prev.count >= 4 && Math.abs(zScore) >= 2.6;

    const nextLevel = this.alpha * v + (1 - this.alpha) * (prev.level + prev.trend);
    const nextTrend = this.beta * (nextLevel - prev.level) + (1 - this.beta) * prev.trend;
    const delta = v - prev.ewmaMean;
    const nextMean = prev.ewmaMean + 0.2 * delta;
    const nextVar = Math.max(0.25, 0.8 * (prev.ewmaVar + 0.2 * delta * delta));

    const updated: SeriesTrendState = {
      level: nextLevel,
      trend: nextTrend,
      ewmaMean: nextMean,
      ewmaVar: nextVar,
      count: prev.count + 1,
    };
    this.series.set(seriesKey, updated);

    return {
      forecastNext: nextLevel + nextTrend,
      zScore: Math.round(zScore * 100) / 100,
      isAnomaly,
    };
  }

  forecast(seriesKey: string, fallback = 0): { forecastNext: number; count: number } {
    const s = this.series.get(seriesKey);
    if (!s) return { forecastNext: fallback, count: 0 };
    return { forecastNext: s.level + s.trend, count: s.count };
  }

  exportState(): Record<string, SeriesTrendState> {
    return Object.fromEntries(this.series.entries());
  }

  loadState(state: Record<string, SeriesTrendState>): void {
    this.series.clear();
    for (const [k, v] of Object.entries(state ?? {})) {
      if (v && typeof v.level === 'number') this.series.set(k, v);
    }
  }
}

/**
 * First-order sequence & transition pattern miner over coordination/operational events.
 * Recognises recurring coordination sequences, contention loops, and degradation cascades.
 */
export class SequencePatternMiner {
  private lastEventByScope = new Map<string, string>();
  private transitions = new Map<string, number>();
  private fromTotals = new Map<string, number>();

  observeEvent(scopeKey: string, eventKind: string): void {
    const clean = eventKind.trim();
    if (!clean) return;
    const prev = this.lastEventByScope.get(scopeKey);
    if (prev) {
      const pairKey = `${prev} -> ${clean}`;
      this.transitions.set(pairKey, (this.transitions.get(pairKey) ?? 0) + 1);
      this.fromTotals.set(prev, (this.fromTotals.get(prev) ?? 0) + 1);
    }
    this.lastEventByScope.set(scopeKey, clean);
  }

  listRecurringPatterns(minOccurrences = 2, limit = 15): SaieRecurringPattern[] {
    const patterns: SaieRecurringPattern[] = [];
    for (const [pairKey, count] of this.transitions.entries()) {
      if (count < minOccurrences) continue;
      const [fromEvent, toEvent] = pairKey.split(' -> ');
      const total = this.fromTotals.get(fromEvent) ?? count;
      const prob = Math.round((count / Math.max(1, total)) * 1000) / 1000;

      let classification: SaieRecurringPattern['classification'] = 'operational_pattern';
      let advisoryInsight = `Recurring coordination transition (${Math.round(prob * 100)}% conditional probability).`;

      if (toEvent.includes('conflict') || toEvent.includes('contention') || toEvent.includes('queued')) {
        classification = 'contention_loop';
        advisoryInsight = `Frequent contention following "${fromEvent}" — consider serialized scheduling or pre-emptive capacity balancing.`;
      } else if (toEvent.includes('degraded') || toEvent.includes('fault') || toEvent.includes('failed')) {
        classification = 'degradation_cascade';
        advisoryInsight = `Recurring failure cascade from "${fromEvent}" to "${toEvent}" — pre-stage failover candidates before breach.`;
      } else if (toEvent.includes('verified') || toEvent.includes('recovered') || toEvent.includes('success')) {
        classification = 'healthy_flow';
        advisoryInsight = `Stable recovery/verification pattern confirmed over ${count} observations.`;
      }

      patterns.push({
        patternKey: pairKey,
        fromEvent,
        toEvent,
        occurrences: count,
        transitionProbability: prob,
        classification,
        advisoryInsight,
      });
    }

    return patterns
      .sort((a, b) => b.occurrences - a.occurrences || b.transitionProbability - a.transitionProbability)
      .slice(0, limit);
  }

  exportState() {
    return {
      transitions: Object.fromEntries(this.transitions.entries()),
      fromTotals: Object.fromEntries(this.fromTotals.entries()),
    };
  }

  loadState(state: { transitions?: Record<string, number>; fromTotals?: Record<string, number> }): void {
    this.transitions.clear();
    this.fromTotals.clear();
    for (const [k, v] of Object.entries(state?.transitions ?? {})) {
      if (typeof v === 'number' && v > 0) this.transitions.set(k, v);
    }
    for (const [k, v] of Object.entries(state?.fromTotals ?? {})) {
      if (typeof v === 'number' && v > 0) this.fromTotals.set(k, v);
    }
  }
}

/**
 * Byzantine-Resilient Federated Learning Aggregator.
 * Combines compact model parameter vectors from enrolled, verified peers using:
 * 1. Finite-value & dimension validation
 * 2. L2-norm clipping (bounds individual peer influence)
 * 3. Cosine-similarity poisoning guard against adversarial inverted gradients
 * 4. Coordinate-wise trimmed mean (drops extreme outliers when >= 3 peers participate)
 */
export function aggregateFederatedWeights(params: {
  baseWeights: number[];
  baseBias: number;
  updates: Array<{ peerNodeId: string; sampleCount: number; weights: number[]; bias: number }>;
  maxDeltaNorm?: number;
  minCosineAlignment?: number;
}): {
  aggregatedWeights: number[];
  aggregatedBias: number;
  acceptedPeerIds: string[];
  rejected: Array<{ peerNodeId: string; reason: string }>;
  byzantineGuardTriggered: boolean;
} {
  const dim = params.baseWeights.length;
  const maxDeltaNorm = params.maxDeltaNorm ?? 2.5;
  const minCosineAlignment = params.minCosineAlignment ?? -0.35;

  const accepted: Array<{ peerNodeId: string; weight: number; weights: number[]; bias: number }> = [];
  const rejected: Array<{ peerNodeId: string; reason: string }> = [];
  let byzantineGuardTriggered = false;

  for (const u of params.updates) {
    if (!Array.isArray(u.weights) || u.weights.length !== dim) {
      rejected.push({ peerNodeId: u.peerNodeId, reason: `Vector dimension mismatch (expected ${dim}).` });
      byzantineGuardTriggered = true;
      continue;
    }
    if (!Number.isFinite(u.bias) || u.weights.some((w) => !Number.isFinite(w))) {
      rejected.push({ peerNodeId: u.peerNodeId, reason: 'Non-finite (NaN/Infinity) model weights rejected.' });
      byzantineGuardTriggered = true;
      continue;
    }
    if (u.sampleCount <= 0 || u.sampleCount > 100_000) {
      rejected.push({ peerNodeId: u.peerNodeId, reason: `Invalid sampleCount (${u.sampleCount}).` });
      byzantineGuardTriggered = true;
      continue;
    }

    const delta = u.weights.map((w, i) => w - params.baseWeights[i]);
    const deltaNorm = l2Norm(delta);
    if (deltaNorm > maxDeltaNorm * 3.0) {
      rejected.push({
        peerNodeId: u.peerNodeId,
        reason: `Poisoning guard rejected extreme weight norm (${deltaNorm.toFixed(2)} > ${(maxDeltaNorm * 3.0).toFixed(2)}).`,
      });
      byzantineGuardTriggered = true;
      continue;
    }

    if (l2Norm(params.baseWeights) > 0.25) {
      const cos = cosineSimilarity(u.weights, params.baseWeights);
      if (cos < minCosineAlignment) {
        rejected.push({
          peerNodeId: u.peerNodeId,
          reason: `Poisoning guard rejected adversarially inverted update (cosine=${cos.toFixed(2)} < ${minCosineAlignment}).`,
        });
        byzantineGuardTriggered = true;
        continue;
      }
    }

    // Clip delta to bounded L2 ball
    const scale = deltaNorm > maxDeltaNorm ? maxDeltaNorm / deltaNorm : 1;
    const clippedWeights = params.baseWeights.map((bw, i) => bw + delta[i] * scale);
    const clippedBias = clamp(u.bias, params.baseBias - 2.0, params.baseBias + 2.0);

    accepted.push({
      peerNodeId: u.peerNodeId,
      weight: Math.min(u.sampleCount, 500),
      weights: clippedWeights,
      bias: clippedBias,
    });
  }

  if (accepted.length === 0) {
    return {
      aggregatedWeights: [...params.baseWeights],
      aggregatedBias: params.baseBias,
      acceptedPeerIds: [],
      rejected,
      byzantineGuardTriggered,
    };
  }

  // Coordinate-wise trimmed mean when >= 3 peer updates; sample-weighted average otherwise
  const aggWeights = new Array(dim).fill(0);
  const trim = accepted.length >= 3 ? 1 : 0;

  for (let d = 0; d < dim; d++) {
    const vals = accepted.map((a) => a.weights[d]).sort((x, y) => x - y);
    const sliced = trim > 0 ? vals.slice(trim, vals.length - trim) : vals;
    const meanVal = sliced.reduce((s, v) => s + v, 0) / sliced.length;
    // Blend 50% with local base model for stability
    aggWeights[d] = Math.round((params.baseWeights[d] * 0.5 + meanVal * 0.5) * 100000) / 100000;
  }

  const biases = accepted.map((a) => a.bias).sort((x, y) => x - y);
  const slicedBiases = trim > 0 ? biases.slice(trim, biases.length - trim) : biases;
  const meanBias = slicedBiases.reduce((s, v) => s + v, 0) / slicedBiases.length;
  const aggBias = Math.round((params.baseBias * 0.5 + meanBias * 0.5) * 100000) / 100000;

  return {
    aggregatedWeights: aggWeights,
    aggregatedBias: aggBias,
    acceptedPeerIds: accepted.map((a) => a.peerNodeId),
    rejected,
    byzantineGuardTriggered,
  };
}
