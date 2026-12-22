import {
  AlertTriangle,
  CheckCircle2,
  Compass,
  FlaskConical,
  RefreshCw,
  Scale,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import React, { useState } from 'react';
import { soscApi } from '../api';

interface GeneralIntelligenceTabProps {
  gilData: any;
  onRefresh: () => Promise<void>;
  onBanner: (banner: { kind: 'info' | 'error' | 'success'; text: string }) => void;
}

function epistemicOriginStyle(origin?: string): string {
  switch (origin) {
    case 'physically_observed':
      return 'text-emerald-800 font-semibold';
    case 'verified':
      return 'text-emerald-700 font-semibold';
    case 'directly_observed':
      return 'text-blue-700 font-medium';
    case 'inferred':
      return 'text-amber-700 font-medium';
    case 'simulated':
      return 'text-rose-700 font-semibold';
    default:
      return 'text-slate-600';
  }
}

function formatShortTime(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function GeneralIntelligenceTab({ gilData, onRefresh, onBanner }: GeneralIntelligenceTabProps) {
  const [busy, setBusy] = useState<string | null>(null);

  // Record observation form
  const [obsDomain, setObsDomain] = useState('general');
  const [obsSubject, setObsSubject] = useState('');
  const [obsAttr, setObsAttr] = useState('operational_state');
  const [obsStatement, setObsStatement] = useState('');
  const [obsOrigin, setObsOrigin] = useState<
    'physically_observed' | 'directly_observed' | 'verified' | 'inferred' | 'simulated'
  >('directly_observed');

  // Formulate hypothesis form
  const [hypDomain, setHypDomain] = useState('general');
  const [hypSubject, setHypSubject] = useState('');
  const [hypCondition, setHypCondition] = useState('');
  const [hypExp1, setHypExp1] = useState('');
  const [hypExp2, setHypExp2] = useState('');
  const [hypEvidenceNeeded, setHypEvidenceNeeded] = useState('');

  // Generate recommendation form
  const [recDomain, setRecDomain] = useState('general');
  const [recSubject, setRecSubject] = useState('');
  const [recObjective, setRecObjective] = useState('');
  const [recCapability, setRecCapability] = useState('');
  const [recOperation, setRecOperation] = useState('');

  // Reflection form
  const [refSubject, setRefSubject] = useState('');
  const [refOperation, setRefOperation] = useState('');
  const [refExpected, setRefExpected] = useState('');
  const [refActual, setRefActual] = useState('');
  const [refLesson, setRefLesson] = useState('');
  const [refSucceeded, setRefSucceeded] = useState(true);

  const env = gilData?.environment;
  const observations: any[] = gilData?.observations ?? [];
  const hypotheses: any[] = gilData?.hypotheses ?? [];
  const recommendations: any[] = gilData?.recommendations ?? [];
  const lessons: any[] = gilData?.lessons ?? [];
  const pendingApprovals: any[] = gilData?.pendingApprovals ?? [];
  const adapters: any[] = gilData?.domainAdapters ?? [];
  const stages: string[] = gilData?.conceptualCycle ?? [
    'observe',
    'understand',
    'hypothesise',
    'verify',
    'reason',
    'recommend',
    'coordinate',
    'evaluate',
    'learn',
  ];

  async function run(key: string, fn: () => Promise<void>) {
    setBusy(key);
    try {
      await fn();
    } catch (err) {
      onBanner({ kind: 'error', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  async function handleCaptureEnvironment() {
    await run('capture', async () => {
      const res = await soscApi.gilObserve({ captureEnvironment: true });
      onBanner({
        kind: 'success',
        text: `Captured ${res.capturedCount ?? 0} live environment observation(s) across ${adapters.length} registered domain adapter(s).`,
      });
      await onRefresh();
    });
  }

  async function handleReevaluate() {
    await run('reeval', async () => {
      const rep = await soscApi.gilReevaluate();
      onBanner({
        kind: 'info',
        text: `Re-evaluation complete: ${rep.newlyMarkedStaleObservations} stale observation(s), ${rep.newlyMarkedStaleHypotheses} stale hypothesis(es), ${rep.contradictionPairsDetected} contradiction pair(s) flagged.`,
      });
      await onRefresh();
    });
  }

  async function handleRecordObservation(e: React.FormEvent) {
    e.preventDefault();
    if (!obsSubject.trim() || !obsStatement.trim()) return;
    await run('obs', async () => {
      await soscApi.gilObserve({
        domain: obsDomain.trim() || 'general',
        subjectRef: obsSubject.trim(),
        attributeKey: obsAttr.trim() || 'state',
        statement: obsStatement.trim(),
        epistemicOrigin: obsOrigin,
        sourceKind: 'operator_input',
      });
      setObsStatement('');
      onBanner({
        kind: 'success',
        text: `Recorded observation on "${obsSubject.trim()}" with epistemic origin "${obsOrigin}".`,
      });
      await onRefresh();
    });
  }

  async function handleFormulateHypothesis(e: React.FormEvent) {
    e.preventDefault();
    if (!hypSubject.trim() || !hypCondition.trim() || !hypExp1.trim()) return;
    await run('hyp', async () => {
      const explanations = [
        { statement: hypExp1.trim(), initialConfidence: 0.5 },
        ...(hypExp2.trim() ? [{ statement: hypExp2.trim(), initialConfidence: 0.4 }] : []),
      ];
      await soscApi.gilFormulateHypothesis({
        domain: hypDomain.trim() || 'general',
        subjectRef: hypSubject.trim(),
        unknownCondition: hypCondition.trim(),
        explanations,
        distinguishingEvidenceNeeded: hypEvidenceNeeded
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      });
      setHypCondition('');
      setHypExp1('');
      setHypExp2('');
      setHypEvidenceNeeded('');
      onBanner({
        kind: 'success',
        text: `Formulated inferred hypothesis for "${hypSubject.trim()}". Requires bounded verification before elevation.`,
      });
      await onRefresh();
    });
  }

  async function handleRequestVerification(hypothesisId: string, subjectRef: string) {
    await run(`reqver_${hypothesisId}`, async () => {
      await soscApi.gilRequestHypothesisVerification(hypothesisId, {
        method: 'read_only_probe',
        description: `Bounded read-only diagnostic check for ${subjectRef}`,
        safetyConstraints: ['read_only', 'no_state_mutation'],
      });
      onBanner({
        kind: 'info',
        text: `Created bounded verification request for ${hypothesisId} (evaluated against live SDIM/Security policy; zero auto-execution).`,
      });
      await onRefresh();
    });
  }

  async function handleEvaluateHypothesis(
    hypothesisId: string,
    outcome: 'supported' | 'refuted' | 'inconclusive',
    origin: 'verified' | 'inferred'
  ) {
    await run(`eval_${hypothesisId}`, async () => {
      await soscApi.gilEvaluateHypothesis(hypothesisId, {
        outcome,
        epistemicOrigin: origin,
        evidenceSummary:
          outcome === 'supported'
            ? `Operator confirmed hypothesis via ${origin} evidence.`
            : outcome === 'refuted'
              ? `Operator refuted hypothesis via ${origin} evidence.`
              : `Evidence remains inconclusive; further verification needed.`,
      });
      onBanner({
        kind: 'success',
        text: `Updated hypothesis ${hypothesisId} outcome to "${outcome}" (origin: ${origin}).`,
      });
      await onRefresh();
    });
  }

  async function handleGenerateRecommendation(e: React.FormEvent) {
    e.preventDefault();
    if (!recSubject.trim() || !recObjective.trim()) return;
    await run('rec', async () => {
      const rec = await soscApi.gilGenerateRecommendation({
        domain: recDomain.trim() || 'general',
        subjectRef: recSubject.trim(),
        objective: recObjective.trim(),
        proposedCapabilityId: recCapability.trim() || undefined,
        proposedOperationId: recOperation.trim() || undefined,
      });
      setRecObjective('');
      onBanner({
        kind: 'success',
        text: `Generated advisory recommendation ${rec.recommendationId} (${rec.status}; executed=false).`,
      });
      await onRefresh();
    });
  }

  async function handleCoordinateCab(recommendationId: string) {
    await run(`coord_${recommendationId}`, async () => {
      const res = await soscApi.gilCoordinateRecommendation(recommendationId, {
        explicitOperatorApproval: true,
        executeNow: false,
      });
      onBanner({
        kind: 'info',
        text: `CAB Coordination Gate verdict: ${res.cabArbitrationVerdict?.verdict ?? res.recommendation?.status}. Executed: ${String(res.executed)}.`,
      });
      await onRefresh();
    });
  }

  async function handleReflect(e: React.FormEvent) {
    e.preventDefault();
    if (!refSubject.trim() || !refOperation.trim() || !refLesson.trim()) return;
    await run('ref', async () => {
      await soscApi.gilReflect({
        domain: 'general',
        subjectRef: refSubject.trim(),
        operationRef: refOperation.trim(),
        expectedOutcome: refExpected.trim() || 'Expected clean completion',
        actualOutcome: refActual.trim() || (refSucceeded ? 'Succeeded as expected' : 'Failed during execution'),
        succeeded: refSucceeded,
        epistemicOrigin: 'verified',
        lessonLearned: refLesson.trim(),
      });
      setRefLesson('');
      setRefActual('');
      onBanner({ kind: 'success', text: 'Recorded verified reflection lesson into persistent operational memory.' });
      await onRefresh();
    });
  }

  return (
    <div className="space-y-6">
      {/* Architectural Guarantee Strip + Cycle Ribbon */}
      <div className="border border-slate-200 rounded-lg bg-white p-4 space-y-3">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Compass className="h-4 w-4 text-blue-700" />
              <span>General Intelligence Layer (GIL)</span>
              <span className="text-xs font-mono text-slate-500 font-normal">
                · {env?.operatingMode ?? 'local_fallback'} mode · read-only safe
              </span>
            </div>
            <p className="text-xs text-slate-600 mt-1">
              {gilData?.architecturalPrinciple ??
                'Intelligence is general. Authority is specific. Execution is controlled.'}{' '}
              Recommendations never bypass SDIM, SecurityEngine, URAL, or CAB.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void handleCaptureEnvironment()}
              disabled={busy !== null}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${busy === 'capture' ? 'animate-spin' : ''}`} />
              <span>Capture Live Observations</span>
            </button>
            <button
              type="button"
              onClick={() => void handleReevaluate()}
              disabled={busy !== null}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-50"
            >
              <Scale className="h-3.5 w-3.5" />
              <span>Re-evaluate Stale &amp; Contradictions</span>
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-slate-100 text-[11px] font-mono text-slate-600">
          {stages.map((st, idx) => (
            <React.Fragment key={st}>
              <span className="px-2 py-0.5 bg-slate-50 border border-slate-200 rounded text-slate-700">
                {idx + 1}. {st}
              </span>
              {idx < stages.length - 1 ? <span className="text-slate-400">→</span> : null}
            </React.Fragment>
          ))}
        </div>
      </div>

      {/* 6-Part Unified Environment Understanding */}
      <div className="border border-slate-200 rounded-lg bg-white p-4 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-900">Coherent Environment Understanding</h2>
            <p className="text-xs text-slate-500">
              Domain-independent representation across {adapters.length} active adapter(s):{' '}
              {(env?.contents?.domainsRepresented ?? []).join(', ') || 'none'}
            </p>
          </div>
          <div className="text-xs font-mono text-slate-600">
            Execution Available: {env?.executionCapabilityAvailable ? 'YES (Authorized Only)' : 'NO (Advisory Functional)'}
          </div>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-6 border border-slate-200 rounded-md divide-y lg:divide-y-0 lg:divide-x divide-slate-200 text-xs">
          <div className="p-3">
            <div className="text-slate-500">Contents</div>
            <div className="mt-1 font-semibold text-slate-900 tabular-nums text-sm">
              {(env?.contents?.registeredSystemsCount ?? 0) +
                (env?.contents?.discoveredDevicesCount ?? 0) +
                (env?.contents?.utkiEntitiesCount ?? 0)}
            </div>
            <div className="text-[11px] text-slate-500">
              {env?.contents?.connectedSystemsCount ?? 0} live sys · {env?.contents?.discoveredDevicesCount ?? 0} dev
            </div>
          </div>
          <div className="p-3">
            <div className="text-slate-500">Relationships</div>
            <div className="mt-1 font-semibold text-slate-900 tabular-nums text-sm">
              {(env?.relationships?.utkiEdgesCount ?? 0) + (env?.relationships?.federatedPeersCount ?? 0)}
            </div>
            <div className="text-[11px] text-slate-500">
              {env?.relationships?.utkiEdgesCount ?? 0} UTKI · {env?.relationships?.federatedPeersCount ?? 0} peers
            </div>
          </div>
          <div className="p-3">
            <div className="text-slate-500">Capabilities</div>
            <div className="mt-1 font-semibold text-slate-900 tabular-nums text-sm">
              {env?.capabilities?.verifiedLiveCount ?? 0} live
            </div>
            <div className="text-[11px] text-slate-500">
              {env?.capabilities?.documentedOnlyCount ?? 0} doc · {env?.capabilities?.genericOperationsCount ?? 0} ops
            </div>
          </div>
          <div className="p-3">
            <div className="text-slate-500">Behavior</div>
            <div className="mt-1 font-semibold text-slate-900 tabular-nums text-sm">
              {env?.operationalBehavior?.succeededOperations ?? 0}/{env?.operationalBehavior?.totalRecordedOperations ?? 0}
            </div>
            <div className="text-[11px] text-slate-500">
              {env?.operationalBehavior?.activeLessonsCount ?? 0} lessons · {env?.operationalBehavior?.saieObservationsIngested ?? 0} SAIE
            </div>
          </div>
          <div className="p-3">
            <div className="text-slate-500">Constraints</div>
            <div className="mt-1 font-semibold text-slate-900 tabular-nums text-sm">
              {env?.dependenciesAndConstraints?.sdimLifecycleState ?? 'UNKNOWN'}
            </div>
            <div className="text-[11px] text-slate-500">
              {env?.dependenciesAndConstraints?.activeResourceLeasesCount ?? 0} leases ·{' '}
              {env?.dependenciesAndConstraints?.pendingApprovalsCount ?? 0} pending
            </div>
          </div>
          <div className="p-3">
            <div className="text-slate-500">Unknowns</div>
            <div className="mt-1 font-semibold text-amber-700 tabular-nums text-sm">
              {(env?.unknownsAndContradictions?.openHypothesesCount ?? 0) +
                (env?.unknownsAndContradictions?.contradictoryObservationsCount ?? 0) +
                (env?.unknownsAndContradictions?.staleObservationsCount ?? 0)}
            </div>
            <div className="text-[11px] text-slate-500">
              {env?.unknownsAndContradictions?.openHypothesesCount ?? 0} hyp ·{' '}
              {env?.unknownsAndContradictions?.contradictoryObservationsCount ?? 0} conflicts
            </div>
          </div>
        </div>

        {(env?.unknownsAndContradictions?.items ?? []).length > 0 ? (
          <div className="border-t border-slate-100 pt-3">
            <div className="text-xs font-medium text-slate-700 mb-2">Explicit Uncertainties &amp; Contradictions</div>
            <div className="space-y-1.5">
              {(env.unknownsAndContradictions.items as any[]).slice(0, 6).map((u) => (
                <div
                  key={`${u.kind}_${u.id}`}
                  className="flex items-start gap-2 text-xs text-slate-700 bg-amber-50/60 border border-amber-200/70 rounded px-2.5 py-1.5"
                >
                  <AlertTriangle className="h-3.5 w-3.5 text-amber-700 shrink-0 mt-0.5" />
                  <span className="font-mono text-[11px] text-amber-900 shrink-0">[{u.kind}]</span>
                  <span className="font-medium text-slate-900 shrink-0">{u.subjectRef}:</span>
                  <span>{u.summary}</span>
                </div>
              ))}
            </div>
          </div>
        ) : null}
      </div>

      {/* Observations vs Hypotheses (Strict Epistemic Separation) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Observations */}
        <div className="border border-slate-200 rounded-lg bg-white p-4 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">Contextualized Observations</h3>
              <p className="text-xs text-slate-500">
                Direct facts (`physically_observed`, `directly_observed`, `verified`) separated from `inferred` &amp; `simulated`
              </p>
            </div>
            <span className="text-xs font-mono text-slate-500 tabular-nums">{observations.length} records</span>
          </div>

          <form onSubmit={handleRecordObservation} className="space-y-2 border-b border-slate-100 pb-4">
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                value={obsDomain}
                onChange={(e) => setObsDomain(e.target.value)}
                placeholder="Domain (e.g. logistics, hardware)"
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
              />
              <input
                type="text"
                value={obsSubject}
                onChange={(e) => setObsSubject(e.target.value)}
                placeholder="Subject ref (system/device/entity)"
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
                required
              />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                value={obsAttr}
                onChange={(e) => setObsAttr(e.target.value)}
                placeholder="Attribute key"
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
              />
              <select
                value={obsOrigin}
                onChange={(e) => setObsOrigin(e.target.value as any)}
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md bg-white"
              >
                <option value="directly_observed">directly_observed (fact)</option>
                <option value="physically_observed">physically_observed (hardware)</option>
                <option value="verified">verified (confirmed)</option>
                <option value="inferred">inferred (non-fact)</option>
                <option value="simulated">simulated (non-fact)</option>
              </select>
            </div>
            <div className="flex gap-2">
              <input
                type="text"
                value={obsStatement}
                onChange={(e) => setObsStatement(e.target.value)}
                placeholder="Observed statement..."
                className="flex-1 px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
                required
              />
              <button
                type="submit"
                disabled={busy !== null}
                className="px-3 py-1.5 text-xs font-medium text-white bg-slate-900 rounded-md hover:bg-slate-800 disabled:opacity-50"
              >
                Record
              </button>
            </div>
          </form>

          <div className="space-y-2 max-h-80 overflow-y-auto">
            {observations.length === 0 ? (
              <div className="text-xs text-slate-500 py-4 text-center">
                No observations recorded yet. Capture live environment observations or enter a domain observation above.
              </div>
            ) : (
              observations.slice(0, 15).map((obs) => (
                <div key={obs.observationId} className="border border-slate-200 rounded-md p-2.5 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-slate-900">
                      {obs.subjectRef} · <span className="font-mono text-slate-600">{obs.attributeKey}</span>
                    </span>
                    <span className={`font-mono text-[11px] ${epistemicOriginStyle(obs.epistemicOrigin)}`}>
                      {obs.epistemicOrigin}
                    </span>
                  </div>
                  <p className="text-slate-700">{obs.statement}</p>
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-slate-500 font-mono">
                    <span>domain:{obs.domain}</span>
                    <span>conf:{Math.round((obs.confidence ?? 0) * 100)}%</span>
                    <span>{formatShortTime(obs.observedAt)}</span>
                    {obs.stale ? <span className="text-amber-700 font-semibold">STALE</span> : null}
                    {(obs.contradictsObservationIds?.length ?? 0) > 0 ? (
                      <span className="text-red-700 font-semibold">
                        CONFLICTS ({obs.contradictsObservationIds.length})
                      </span>
                    ) : null}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Hypotheses & Bounded Verification */}
        <div className="border border-slate-200 rounded-lg bg-white p-4 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-1.5">
                <FlaskConical className="h-4 w-4 text-amber-700" />
                <span>Hypotheses &amp; Bounded Verification</span>
              </h3>
              <p className="text-xs text-slate-500">
                Explicitly inferred explanations; verification stays bounded by live permissions
              </p>
            </div>
            <span className="text-xs font-mono text-slate-500 tabular-nums">{hypotheses.length} records</span>
          </div>

          <form onSubmit={handleFormulateHypothesis} className="space-y-2 border-b border-slate-100 pb-4">
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                value={hypDomain}
                onChange={(e) => setHypDomain(e.target.value)}
                placeholder="Domain"
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
              />
              <input
                type="text"
                value={hypSubject}
                onChange={(e) => setHypSubject(e.target.value)}
                placeholder="Subject ref"
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
                required
              />
            </div>
            <input
              type="text"
              value={hypCondition}
              onChange={(e) => setHypCondition(e.target.value)}
              placeholder="Unknown or uncertain condition..."
              className="w-full px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
              required
            />
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                value={hypExp1}
                onChange={(e) => setHypExp1(e.target.value)}
                placeholder="Candidate explanation A"
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
                required
              />
              <input
                type="text"
                value={hypExp2}
                onChange={(e) => setHypExp2(e.target.value)}
                placeholder="Competing explanation B (optional)"
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
              />
            </div>
            <div className="flex gap-2">
              <input
                type="text"
                value={hypEvidenceNeeded}
                onChange={(e) => setHypEvidenceNeeded(e.target.value)}
                placeholder="Distinguishing evidence needed (comma-separated)"
                className="flex-1 px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
              />
              <button
                type="submit"
                disabled={busy !== null}
                className="px-3 py-1.5 text-xs font-medium text-white bg-amber-700 rounded-md hover:bg-amber-800 disabled:opacity-50"
              >
                Formulate
              </button>
            </div>
          </form>

          <div className="space-y-2 max-h-80 overflow-y-auto">
            {hypotheses.length === 0 ? (
              <div className="text-xs text-slate-500 py-4 text-center">No active hypotheses.</div>
            ) : (
              hypotheses.slice(0, 12).map((h) => (
                <div key={h.hypothesisId} className="border border-slate-200 rounded-md p-2.5 text-xs space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-slate-900">{h.unknownCondition}</span>
                    <span className={`font-mono text-[11px] ${epistemicOriginStyle(h.epistemicOrigin)}`}>
                      {h.epistemicOrigin} · {h.status}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-600">
                    Subject: <span className="font-mono">{h.subjectRef}</span> · Confidence:{' '}
                    <span className="font-mono">{Math.round((h.confidence ?? 0) * 100)}%</span>
                  </div>
                  <ul className="list-disc pl-4 text-slate-700 space-y-0.5">
                    {(h.explanations ?? []).map((ex: any) => (
                      <li key={ex.explanationId}>
                        {ex.statement} ({Math.round((ex.confidence ?? 0) * 100)}%)
                      </li>
                    ))}
                  </ul>
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    <button
                      type="button"
                      disabled={busy !== null}
                      onClick={() => void handleRequestVerification(h.hypothesisId, h.subjectRef)}
                      className="px-2 py-1 text-[11px] font-medium border border-slate-300 rounded hover:bg-slate-50"
                    >
                      Request Bounded Check
                    </button>
                    <button
                      type="button"
                      disabled={busy !== null}
                      onClick={() => void handleEvaluateHypothesis(h.hypothesisId, 'supported', 'verified')}
                      className="px-2 py-1 text-[11px] font-medium text-emerald-800 border border-emerald-300 rounded hover:bg-emerald-50"
                    >
                      Confirm (Verified)
                    </button>
                    <button
                      type="button"
                      disabled={busy !== null}
                      onClick={() => void handleEvaluateHypothesis(h.hypothesisId, 'refuted', 'verified')}
                      className="px-2 py-1 text-[11px] font-medium text-red-800 border border-red-300 rounded hover:bg-red-50"
                    >
                      Refute
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Decision Support, 5-Tier Authority Separation & Pending Approvals */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-8 border border-slate-200 rounded-lg bg-white p-4 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-1.5">
                <Sparkles className="h-4 w-4 text-blue-700" />
                <span>Explainable Decision Support &amp; Authority Separation</span>
              </h3>
              <p className="text-xs text-slate-500">
                Evaluates evidence, capabilities, constraints, resources, risk, permissions, and history — never auto-executes
              </p>
            </div>
            <span className="text-xs font-mono text-slate-500">{recommendations.length} recommendations</span>
          </div>

          <form onSubmit={handleGenerateRecommendation} className="space-y-2 border-b border-slate-100 pb-4">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <input
                type="text"
                value={recDomain}
                onChange={(e) => setRecDomain(e.target.value)}
                placeholder="Domain"
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
              />
              <input
                type="text"
                value={recSubject}
                onChange={(e) => setRecSubject(e.target.value)}
                placeholder="Subject / System ref"
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
                required
              />
              <input
                type="text"
                value={recCapability}
                onChange={(e) => setRecCapability(e.target.value)}
                placeholder="Optional capabilityId"
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <input
                type="text"
                value={recObjective}
                onChange={(e) => setRecObjective(e.target.value)}
                placeholder="Decision objective..."
                className="sm:col-span-2 px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
                required
              />
              <div className="flex gap-2">
                <input
                  type="text"
                  value={recOperation}
                  onChange={(e) => setRecOperation(e.target.value)}
                  placeholder="Optional operationId"
                  className="flex-1 px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
                />
                <button
                  type="submit"
                  disabled={busy !== null}
                  className="px-3 py-1.5 text-xs font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 disabled:opacity-50"
                >
                  Evaluate
                </button>
              </div>
            </div>
          </form>

          <div className="space-y-3 max-h-96 overflow-y-auto">
            {recommendations.length === 0 ? (
              <div className="text-xs text-slate-500 py-4 text-center">No recommendations evaluated yet.</div>
            ) : (
              recommendations.slice(0, 8).map((rec) => (
                <div key={rec.recommendationId} className="border border-slate-200 rounded-md p-3 text-xs space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="font-semibold text-slate-900">{rec.recommendedActionSummary}</div>
                      <div className="text-[11px] text-slate-500">
                        Objective: {rec.objective} · Subject: <span className="font-mono">{rec.subjectRef}</span>
                      </div>
                    </div>
                    <span className="font-mono text-[11px] text-slate-700 shrink-0">
                      {rec.status} · risk:{rec.criteria?.riskAndUncertainty?.riskLevel ?? 'unknown'}
                    </span>
                  </div>
                  <p className="text-slate-700">{rec.justification}</p>

                  {rec.authoritySeparation ? (
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2 bg-slate-50 border border-slate-200 rounded p-2 text-[11px]">
                      <div>
                        <span className="font-semibold text-slate-800">Knows (direct facts):</span>{' '}
                        {rec.authoritySeparation.whatIntelligenceKnows?.length ?? 0} item(s)
                      </div>
                      <div>
                        <span className="font-semibold text-amber-800">Believes (inferred):</span>{' '}
                        {rec.authoritySeparation.whatIntelligenceBelieves?.length ?? 0} item(s)
                      </div>
                      <div>
                        <span className="font-semibold text-blue-800">Authorized to Request:</span>{' '}
                        {rec.authoritySeparation.whatIntelligenceIsAuthorizedToRequest}
                      </div>
                      <div>
                        <span className="font-semibold text-emerald-800">Execution Infrastructure:</span>{' '}
                        {rec.authoritySeparation.whatExecutionInfrastructureIsAuthorizedToPerform}
                      </div>
                    </div>
                  ) : null}

                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                    <span className="text-[11px] font-mono text-slate-500">
                      grantsAuthority=false · autoExec=false · confidence={Math.round((rec.confidence ?? 0) * 100)}%
                    </span>
                    <button
                      type="button"
                      disabled={busy !== null}
                      onClick={() => void handleCoordinateCab(rec.recommendationId)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium text-blue-800 border border-blue-300 rounded hover:bg-blue-50"
                    >
                      <ShieldCheck className="h-3.5 w-3.5" />
                      <span>Submit to CAB Coordination Gate</span>
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Pending Approvals Aggregator (EAC + ARE + GIL) */}
        <div className="lg:col-span-4 border border-slate-200 rounded-lg bg-white p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-1.5">
              <ShieldAlert className="h-4 w-4 text-amber-700" />
              <span>Pending Approvals</span>
            </h3>
            <span className="text-xs font-mono text-slate-500">{pendingApprovals.length}</span>
          </div>
          <p className="text-xs text-slate-500">
            Unified queue across EAC commands, ARE routines, and GIL advisory recommendations awaiting explicit operator sign-off.
          </p>
          <div className="space-y-2 max-h-96 overflow-y-auto">
            {pendingApprovals.length === 0 ? (
              <div className="text-xs text-slate-500 py-4 text-center">No pending approvals.</div>
            ) : (
              pendingApprovals.map((a) => (
                <div key={`${a.sourceSubsystem}_${a.approvalId}`} className="border border-amber-200 bg-amber-50/40 rounded p-2.5 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-[11px] uppercase text-amber-900 font-semibold">
                      {a.sourceSubsystem}
                    </span>
                    <span className="text-[11px] text-slate-500">{formatShortTime(a.requestedAt)}</span>
                  </div>
                  <div className="font-medium text-slate-900">{a.title}</div>
                  <div className="text-[11px] text-slate-600">{a.riskOrReason}</div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Verified Operational Outcomes & Reflection Lessons */}
      <div className="border border-slate-200 rounded-lg bg-white p-4 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-1.5">
              <CheckCircle2 className="h-4 w-4 text-emerald-700" />
              <span>Verified Operational Outcomes &amp; Reflection Lessons</span>
            </h3>
            <p className="text-xs text-slate-500">
              Compares expected vs actual outcomes from CAB, UECL, Orchestration, and operator review; unverified assumptions are never promoted automatically.
            </p>
          </div>
          <span className="text-xs font-mono text-slate-500 tabular-nums">{lessons.length} lessons</span>
        </div>

        <form onSubmit={handleReflect} className="grid grid-cols-1 sm:grid-cols-6 gap-2 border-b border-slate-100 pb-4">
          <input
            type="text"
            value={refSubject}
            onChange={(e) => setRefSubject(e.target.value)}
            placeholder="Subject ref"
            className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
            required
          />
          <input
            type="text"
            value={refOperation}
            onChange={(e) => setRefOperation(e.target.value)}
            placeholder="Operation ref"
            className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
            required
          />
          <input
            type="text"
            value={refExpected}
            onChange={(e) => setRefExpected(e.target.value)}
            placeholder="Expected outcome"
            className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
          />
          <input
            type="text"
            value={refActual}
            onChange={(e) => setRefActual(e.target.value)}
            placeholder="Actual outcome"
            className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
          />
          <input
            type="text"
            value={refLesson}
            onChange={(e) => setRefLesson(e.target.value)}
            placeholder="Lesson learned..."
            className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
            required
          />
          <div className="flex items-center gap-2">
            <select
              value={refSucceeded ? 'succeeded' : 'failed'}
              onChange={(e) => setRefSucceeded(e.target.value === 'succeeded')}
              className="flex-1 px-2 py-1.5 text-xs border border-slate-300 rounded-md bg-white"
            >
              <option value="succeeded">Succeeded</option>
              <option value="failed">Failed</option>
            </select>
            <button
              type="submit"
              disabled={busy !== null}
              className="px-3 py-1.5 text-xs font-medium text-white bg-emerald-700 rounded-md hover:bg-emerald-800 disabled:opacity-50"
            >
              Save
            </button>
          </div>
        </form>

        <div className="space-y-2 max-h-72 overflow-y-auto">
          {lessons.length === 0 ? (
            <div className="text-xs text-slate-500 py-3 text-center">
              No reflection lessons recorded yet. Outcomes from CAB, UECL, and Orchestration automatically appear here.
            </div>
          ) : (
            lessons.slice(0, 15).map((l) => (
              <div key={l.lessonId} className="border border-slate-200 rounded-md p-2.5 text-xs space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-medium text-slate-900">
                    {l.subjectRef} · <span className="font-mono">{l.operationRef}</span>
                  </span>
                  <span className={`font-mono text-[11px] ${epistemicOriginStyle(l.epistemicOrigin)}`}>
                    {l.epistemicOrigin} · {l.matchedExpectation ? 'matched' : 'diverged'}
                  </span>
                </div>
                <p className="text-slate-700">{l.lessonStatement}</p>
                <div className="text-[11px] text-slate-500">
                  Expected: {l.expectedOutcome} | Actual: {l.actualOutcome}
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
