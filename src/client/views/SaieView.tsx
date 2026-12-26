import { Activity, AlertTriangle, BrainCircuit, Play, RotateCcw, Save, ShieldAlert } from 'lucide-react';
import { useState } from 'react';
import { soscApi } from '../api';

interface SaieViewProps {
  data: any;
  onRefresh: () => Promise<void>;
}

export function SaieView({ data, onRefresh }: SaieViewProps) {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null);
  const [rankCapFilter, setRankCapFilter] = useState('');
  const [rankResult, setRankResult] = useState<any>(null);
  const [snapshotReason, setSnapshotReason] = useState('Operator validated model checkpoint');

  async function runAction(fn: () => Promise<void>, okMessage: string) {
    setBusy(true);
    setNotice(null);
    try {
      await fn();
      await onRefresh();
      setNotice({ tone: 'ok', text: okMessage });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  async function handleRunRanker() {
    setBusy(true);
    setNotice(null);
    try {
      const res = await soscApi.rankSaieCandidates({
        capabilityId: rankCapFilter.trim() || undefined,
      });
      setRankResult(res);
      await onRefresh();
      setNotice({
        tone: 'ok',
        text: `SAIE Rank Assigner evaluated ${res.ranked.length + res.excluded.length} live candidate(s) in ${res.inferenceLatencyMs}ms.`,
      });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  if (!data) {
    return (
      <div className="py-12 text-center text-sm text-slate-500">
        Loading SoSC Adaptive Intelligence Engine (SAIE) state...
      </div>
    );
  }

  const telemetry = data.liveTelemetry ?? {};
  const validation = data.models?.governanceValidation;
  const predictions: any[] = data.predictions ?? [];
  const patterns: any[] = data.recurringPatterns ?? [];
  const alerts: any[] = data.alerts ?? [];
  const poisoning: any[] = data.poisoningRejections ?? [];
  const versions: any[] = data.modelVersions ?? [];
  const bench = data.lastControlledBenchmark;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-slate-900">
            SoSC Adaptive Intelligence Engine (SAIE)
          </h1>
          <p className="mt-1 text-sm text-slate-500">
            Embedded online machine learning supporting SoSC coordination, capability ranking, predictive risk
            analysis, and resource advisories — strictly advisory within immutable security boundaries.
          </p>
        </div>
        <div className="flex flex-wrap gap-2 shrink-0">
          <button
            type="button"
            disabled={busy}
            onClick={() =>
              void runAction(
                () => soscApi.runSaieBenchmark(120),
                'Completed isolated controlled benchmark comparing baseline rules vs. SAIE.'
              )
            }
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            Run Controlled Benchmark
          </button>
        </div>
      </div>

      {notice ? (
        <div
          className={`px-4 py-3 rounded-md border text-sm ${
            notice.tone === 'ok'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : 'bg-red-50 border-red-200 text-red-900'
          }`}
        >
          {notice.text}
        </div>
      ) : null}

      {/* Immutable Security Boundary Banner */}
      <div className="border border-slate-200 rounded-lg bg-slate-50/70 p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <ShieldAlert className="h-4 w-4 text-slate-700 mt-0.5 shrink-0" />
          <div className="text-xs text-slate-700">
            <span className="font-semibold text-slate-900">Immutable Non-Override Security Boundary:</span>{' '}
            SAIE is strictly advisory (<span className="font-mono">advisoryOnly=true</span>). Models cannot bypass
            device authentication, SDIM revocation, permission grants, federation membership, or resource lease ownership.
          </div>
        </div>
        <div className="text-xs font-mono text-slate-600 shrink-0">
          Profile: {data.deviceProfile} · {data.activeVersionId}
        </div>
      </div>

      {/* Live Measured Telemetry KPI Strip */}
      <div>
        <div className="mb-2 flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
            Live Operational Telemetry (evaluationMode: live_measured)
          </h2>
          <span
            className={`text-xs font-mono ${
              validation?.passed ? 'text-emerald-700' : 'text-red-700'
            }`}
          >
            Governance Gate: {validation?.passed ? 'PASSED' : 'FAILED'}
          </span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="border border-slate-200 rounded-lg bg-white p-4">
            <div className="text-xs text-slate-500">Authenticated Observations</div>
            <div className="mt-1.5 text-2xl font-mono font-semibold tabular-nums text-slate-900">
              {telemetry.observationsIngested ?? 0}
            </div>
            <div className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
              {telemetry.recommendationsServed ?? 0} rankings served
            </div>
          </div>

          <div className="border border-slate-200 rounded-lg bg-white p-4">
            <div className="text-xs text-slate-500">Measured Outcome Feedback</div>
            <div className="mt-1.5 text-2xl font-mono font-semibold tabular-nums text-slate-900">
              {telemetry.feedbackRecorded ?? 0}
            </div>
            <div className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
              {telemetry.successfulOutcomes ?? 0} ok / {telemetry.unsuccessfulOutcomes ?? 0} failed
              {telemetry.liveSuccessRatePct !== null ? ` (${telemetry.liveSuccessRatePct}%)` : ''}
            </div>
          </div>

          <div className="border border-slate-200 rounded-lg bg-white p-4">
            <div className="text-xs text-slate-500">Live Inference Latency</div>
            <div className="mt-1.5 text-2xl font-mono font-semibold tabular-nums text-slate-900">
              {telemetry.inferenceP95Ms ?? 0} ms
            </div>
            <div className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
              p50: {telemetry.inferenceP50Ms ?? 0}ms · avg: {telemetry.inferenceAvgMs ?? 0}ms
            </div>
          </div>

          <div className="border border-slate-200 rounded-lg bg-white p-4">
            <div className="text-xs text-slate-500">Poisoning Attempts Blocked</div>
            <div className="mt-1.5 text-2xl font-mono font-semibold tabular-nums text-slate-900">
              {telemetry.poisoningAttemptsBlocked ?? 0}
            </div>
            <div className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
              {versions.length} validated version(s)
            </div>
          </div>
        </div>
      </div>

      {/* Empirical Live Continuous Learning Effectiveness */}
      {data.learningEffectiveness ? (
        <section className="border border-slate-200 rounded-lg bg-white p-4 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-700">
              Empirical Continuous Learning Delta (evaluationMode: live_measured)
            </h2>
            <span className="text-xs font-mono text-slate-500">
              status={data.learningEffectiveness.status} · {data.learningEffectiveness.totalVerifiedOutcomes} live outcome(s)
            </span>
          </div>
          <p className="text-xs text-slate-600">{data.learningEffectiveness.summary}</p>
          {data.learningEffectiveness.status === 'measured' ? (
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs pt-1">
              <div className="border border-slate-100 rounded p-2.5 bg-slate-50/60">
                <div className="text-slate-500">Success Rate (Early → Recent)</div>
                <div className="font-mono font-semibold text-slate-900 mt-0.5">
                  {data.learningEffectiveness.earlyWindowSuccessRatePct}% →{' '}
                  {data.learningEffectiveness.recentWindowSuccessRatePct}% (
                  {data.learningEffectiveness.successRateDeltaPct >= 0 ? '+' : ''}
                  {data.learningEffectiveness.successRateDeltaPct}%)
                </div>
              </div>
              <div className="border border-slate-100 rounded p-2.5 bg-slate-50/60">
                <div className="text-slate-500">Avg Latency (Early → Recent)</div>
                <div className="font-mono font-semibold text-slate-900 mt-0.5">
                  {data.learningEffectiveness.earlyWindowAvgLatencyMs}ms →{' '}
                  {data.learningEffectiveness.recentWindowAvgLatencyMs}ms (
                  {data.learningEffectiveness.latencyDeltaMs >= 0 ? '+' : ''}
                  {data.learningEffectiveness.latencyDeltaMs}ms)
                </div>
              </div>
              <div className="border border-slate-100 rounded p-2.5 bg-slate-50/60">
                <div className="text-slate-500">Contention Rate (Early → Recent)</div>
                <div className="font-mono font-semibold text-slate-900 mt-0.5">
                  {data.learningEffectiveness.earlyWindowContentionRatePct}% →{' '}
                  {data.learningEffectiveness.recentWindowContentionRatePct}% (
                  {data.learningEffectiveness.contentionDeltaPct >= 0 ? '+' : ''}
                  {data.learningEffectiveness.contentionDeltaPct}%)
                </div>
              </div>
            </div>
          ) : null}
        </section>
      ) : null}

      {/* Controlled Benchmark Results (Explicitly Separated from Live Operational Metrics) */}
      <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <BrainCircuit className="h-4 w-4 text-blue-700" />
              Controlled Baseline-vs-SAIE Evaluation Benchmark
            </h2>
            <p className="text-xs text-slate-500">
              Executed in an isolated sandbox (never modifies live production weights). Explicitly labeled{' '}
              <span className="font-mono">evaluationMode: controlled_benchmark</span>.
            </p>
          </div>
          {bench ? (
            <span className="text-xs font-mono text-slate-500">
              {bench.episodes} episodes · {new Date(bench.executedAt).toLocaleTimeString()}
            </span>
          ) : null}
        </div>

        {!bench ? (
          <div className="text-xs text-slate-500 py-4 border border-dashed border-slate-200 rounded text-center">
            No controlled benchmark run yet. Click "Run Controlled Benchmark" to measure SAIE vs. static rule baseline.
          </div>
        ) : (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 text-xs">
            <div className="border border-slate-100 rounded p-3 bg-slate-50/60">
              <div className="text-slate-500">Prediction Accuracy</div>
              <div className="mt-1 text-lg font-mono font-semibold tabular-nums text-slate-900">
                {bench.predictionAccuracy.saieLearnedPct}%
              </div>
              <div className="text-emerald-700 font-mono tabular-nums">
                Baseline {bench.predictionAccuracy.baselineRulePct}% ({bench.predictionAccuracy.deltaPct >= 0 ? '+' : ''}
                {bench.predictionAccuracy.deltaPct}%)
              </div>
            </div>
            <div className="border border-slate-100 rounded p-3 bg-slate-50/60">
              <div className="text-slate-500">Coordination Success</div>
              <div className="mt-1 text-lg font-mono font-semibold tabular-nums text-slate-900">
                {bench.coordinationEfficiency.saieSuccessRatePct}%
              </div>
              <div className="text-emerald-700 font-mono tabular-nums">
                Baseline {bench.coordinationEfficiency.baselineSuccessRatePct}% (+
                {bench.coordinationEfficiency.deltaPct}%)
              </div>
            </div>
            <div className="border border-slate-100 rounded p-3 bg-slate-50/60">
              <div className="text-slate-500">Optimal Failover Pick</div>
              <div className="mt-1 text-lg font-mono font-semibold tabular-nums text-slate-900">
                {bench.failoverRecoveryQuality.saieOptimalPickPct}%
              </div>
              <div className="text-emerald-700 font-mono tabular-nums">
                Baseline {bench.failoverRecoveryQuality.baselineOptimalPickPct}% (+
                {bench.failoverRecoveryQuality.deltaPct}%)
              </div>
            </div>
            <div className="border border-slate-100 rounded p-3 bg-slate-50/60">
              <div className="text-slate-500">Inference p50 / p95</div>
              <div className="mt-1 text-lg font-mono font-semibold tabular-nums text-slate-900">
                {bench.latencyAndOverhead.inferenceP95Ms} ms
              </div>
              <div className="text-slate-600 font-mono tabular-nums">
                p50 {bench.latencyAndOverhead.inferenceP50Ms}ms · train {bench.latencyAndOverhead.trainingStepAvgUs}µs
              </div>
            </div>
            <div className="border border-slate-100 rounded p-3 bg-slate-50/60">
              <div className="text-slate-500">Model Memory Footprint</div>
              <div className="mt-1 text-lg font-mono font-semibold tabular-nums text-slate-900">
                {bench.latencyAndOverhead.estimatedModelMemoryKb} KB
              </div>
              <div className="text-slate-600 font-mono">Pure TS · 0 external deps</div>
            </div>
          </div>
        )}
      </section>

      {/* Rank Assigner Live Query */}
      <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">SAIE Rank Assigner (Live Registry & Peers)</h2>
            <p className="text-xs text-slate-500">
              Combines learned outcome posteriors, predicted availability, and SDIM hardware assurance while hard-excluding revoked/unavailable nodes.
            </p>
          </div>
          <div className="flex gap-2">
            <input
              type="text"
              value={rankCapFilter}
              onChange={(e) => setRankCapFilter(e.target.value)}
              placeholder="Optional capabilityId filter"
              className="px-2.5 py-1.5 text-xs font-mono border border-slate-300 rounded-md w-52"
            />
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleRunRanker()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md disabled:opacity-50"
            >
              Evaluate Ranking
            </button>
          </div>
        </div>

        {rankResult ? (
          <div className="space-y-3">
            <div className="text-xs text-slate-700 bg-slate-50 border border-slate-200 rounded p-3">
              {rankResult.optimalCombinationSummary}{' '}
              <span className="font-mono text-slate-500">({rankResult.inferenceLatencyMs}ms)</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-slate-500">
                    <th className="py-2 px-3 font-medium">System / Node</th>
                    <th className="py-2 px-3 font-medium">Capability</th>
                    <th className="py-2 px-3 font-medium">SAIE Score</th>
                    <th className="py-2 px-3 font-medium">Availability</th>
                    <th className="py-2 px-3 font-medium">SDIM Weight</th>
                    <th className="py-2 px-3 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {[...(rankResult.ranked ?? []), ...(rankResult.excluded ?? [])].map((c: any, idx: number) => (
                    <tr key={`${c.nodeId}-${c.systemId}-${c.capabilityId}-${idx}`}>
                      <td className="py-2 px-3 font-mono text-slate-900">
                        <div>{c.systemId}</div>
                        <div className="text-slate-500">{c.nodeId}</div>
                      </td>
                      <td className="py-2 px-3 font-mono text-slate-700">{c.capabilityId}</td>
                      <td className="py-2 px-3 font-mono tabular-nums font-semibold text-slate-900">
                        {c.eligible ? c.compositeScore : '—'}
                      </td>
                      <td className="py-2 px-3 font-mono tabular-nums text-slate-700">
                        {c.eligible ? `${Math.round(c.predictedAvailability * 100)}%` : '0%'}
                      </td>
                      <td className="py-2 px-3 font-mono tabular-nums text-slate-700">{c.sdimAssuranceWeight}</td>
                      <td className="py-2 px-3">
                        {c.eligible ? (
                          <span className="text-emerald-700 font-medium">Eligible</span>
                        ) : (
                          <span className="text-red-700">{c.excludedReason}</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ) : null}
      </section>

      {/* Node Risk Predictions & Governance */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-3">
          <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
            <Activity className="h-4 w-4 text-blue-700" />
            Live Node Risk Predictions & Recurring Patterns
          </h2>
          {predictions.length === 0 ? (
            <div className="text-xs text-slate-500 py-3">
              No authenticated node telemetry observed yet. Predictions populate automatically from live leases,
              orchestration steps, and peer sync snapshots.
            </div>
          ) : (
            <div className="space-y-2">
              {predictions.map((p) => (
                <div key={p.nodeId} className="border border-slate-100 rounded p-3 bg-slate-50/60 text-xs">
                  <div className="flex items-center justify-between font-mono">
                    <span className="font-semibold text-slate-900">{p.nodeId}</span>
                    <span
                      className={
                        p.riskLevel === 'high'
                          ? 'text-red-700 font-semibold'
                          : p.riskLevel === 'elevated'
                            ? 'text-amber-700 font-semibold'
                            : 'text-emerald-700'
                      }
                    >
                      {p.riskLevel.toUpperCase()}
                    </span>
                  </div>
                  <div className="mt-1 font-mono tabular-nums text-slate-600">
                    ConnRisk {Math.round(p.connectivityDegradationRisk * 100)}% · ShortageRisk{' '}
                    {Math.round(p.resourceShortageRisk * 100)}% · NextMem {p.predictedNextMemoryPct}%
                  </div>
                  <div className="mt-1 text-slate-600">{p.recommendedAdvisoryAction}</div>
                </div>
              ))}
            </div>
          )}

          {patterns.length > 0 ? (
            <div className="pt-3 border-t border-slate-100 space-y-1.5">
              <div className="text-xs font-medium text-slate-700">Recurring Operational Sequences</div>
              {patterns.slice(0, 5).map((pt, idx) => {
                const sequenceLabel = Array.isArray(pt?.sequence)
                  ? pt.sequence.join(' → ')
                  : pt?.fromEvent && pt?.toEvent
                    ? `${pt.fromEvent} → ${pt.toEvent}`
                    : pt?.patternKey ?? 'Recurring sequence';
                const probabilityPct = Math.round(((typeof pt?.transitionProbability === 'number' ? pt.transitionProbability : 0)) * 100);
                return (
                  <div key={pt?.patternKey ?? pt?.patternId ?? `pattern-${idx}`} className="flex items-center justify-between gap-2 text-xs font-mono text-slate-600">
                    <span className="truncate">{sequenceLabel}</span>
                    <span className="shrink-0">
                      {pt?.occurrences ?? 0}x ({probabilityPct}%)
                    </span>
                  </div>
                );
              })}
            </div>
          ) : null}
        </section>

        {/* Model Governance & Rollback */}
        <section className="border border-slate-200 rounded-lg bg-white p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Model Governance, Checkpoints & Rollback</h2>
          </div>
          <div className="text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded p-2.5">
            {validation?.reason}
          </div>

          <div className="flex gap-2">
            <input
              type="text"
              value={snapshotReason}
              onChange={(e) => setSnapshotReason(e.target.value)}
              placeholder="Checkpoint reason"
              className="flex-1 px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
            />
            <button
              type="button"
              disabled={busy}
              onClick={() =>
                void runAction(
                  () => soscApi.createSaieModelSnapshot(snapshotReason),
                  'Validated current SAIE weights and created version checkpoint.'
                )
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md disabled:opacity-50"
            >
              <Save className="h-3.5 w-3.5" />
              Save Checkpoint
            </button>
          </div>

          <div className="divide-y divide-slate-100 text-xs">
            {versions.slice(0, 6).map((v) => (
              <div key={v.versionId} className="py-2.5 flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="font-mono font-medium text-slate-900 flex items-center gap-2">
                    <span>{v.versionId}</span>
                    {v.active ? <span className="text-emerald-700 font-semibold">ACTIVE</span> : null}
                  </div>
                  <div className="text-slate-500 truncate">{v.reason}</div>
                </div>
                {!v.active ? (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      void runAction(
                        () => soscApi.rollbackSaieModel(v.versionId),
                        `Rolled back SAIE active model to ${v.versionId}.`
                      )
                    }
                    className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:underline shrink-0"
                  >
                    <RotateCcw className="h-3 w-3" />
                    Rollback
                  </button>
                ) : null}
              </div>
            ))}
          </div>

          {alerts.length > 0 || poisoning.length > 0 ? (
            <div className="pt-3 border-t border-slate-100 space-y-2">
              <div className="text-xs font-medium text-slate-700 flex items-center gap-1.5">
                <AlertTriangle className="h-3.5 w-3.5 text-amber-600" />
                Recent Alerts & Poisoning Blocks
              </div>
              {alerts.slice(0, 4).map((a) => (
                <div key={a.alertId} className="text-xs text-slate-600 border-l-2 border-amber-400 pl-2.5">
                  <span className="font-mono text-slate-800">[{a.category}]</span> {a.summary}
                </div>
              ))}
            </div>
          ) : null}
        </section>
      </div>
    </div>
  );
}
