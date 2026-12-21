import { Check, Cpu, Play, Plus, RefreshCw, ShieldOff, Square, Terminal } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { soscApi } from '../api';

function stateTone(state: string): string {
  switch (state) {
    case 'active':
    case 'completed':
    case 'succeeded':
    case 'AUTHORISED':
    case 'VERIFIED':
    case 'AVAILABLE':
    case 'verified_compatible':
      return 'text-emerald-700';
    case 'pending_approval':
    case 'awaiting_approval':
    case 'running':
    case 'paused_device_disconnected':
    case 'suspended':
    case 'conditionally_compatible':
    case 'DISCOVERED':
    case 'DECLARED':
      return 'text-amber-700';
    case 'revoked_terminated':
    case 'revoked':
    case 'cancelled':
    case 'halted_failure_threshold':
    case 'failed':
    case 'denied':
    case 'UNAVAILABLE':
    case 'unsupported':
      return 'text-red-700';
    case 'skipped_concurrent_duplicate':
    case 'deferred_contention':
      return 'text-slate-600';
    default:
      return 'text-slate-600';
  }
}

export function OperationalIntelligencePanel() {
  const [overview, setOverview] = useState<any | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [section, setSection] = useState<'compiler' | 'routines' | 'catalogue' | 'environment' | 'runtime_compat'>('compiler');

  // UOIC Compiler & Mode A state
  const [intentText, setIntentText] = useState('inspect host telemetry');
  const [selectedOpKey, setSelectedOpKey] = useState('');
  const [preferredManufacturer, setPreferredManufacturer] = useState('');
  const [compiledIr, setCompiledIr] = useState<any | null>(null);
  const [singleResult, setSingleResult] = useState<any | null>(null);
  const [benchmarkResult, setBenchmarkResult] = useState<any | null>(null);

  // Mode B Routine Builder state
  const [routineName, setRoutineName] = useState('');
  const [routineOpKey, setRoutineOpKey] = useState('op.host.inspect_telemetry');
  const [routineTrigger, setRoutineTrigger] = useState<'manual_sequence' | 'scheduled_interval' | 'event_triggered' | 'conditional_trigger'>('scheduled_interval');
  const [routineIntervalSec, setRoutineIntervalSec] = useState(300);
  const [routineEventTopic, setRoutineEventTopic] = useState('sosc.telemetry.alert');
  const [routineMaxExecutions, setRoutineMaxExecutions] = useState(10);
  const [routineAutoApprove, setRoutineAutoApprove] = useState(true);
  const [emitTopic, setEmitTopic] = useState('sosc.telemetry.alert');

  // Catalogue filter
  const [catalogueQuery, setCatalogueQuery] = useState('');

  const loadOverview = useCallback(async () => {
    try {
      const data = await soscApi.getOperationsOverview();
      setOverview(data);
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  const handleCompile = async () => {
    setBusy('compile');
    setNotice(null);
    try {
      const ir = await soscApi.compileOperationIntent({
        intentText: selectedOpKey ? undefined : intentText,
        operationKey: selectedOpKey || undefined,
        preferredManufacturerId: preferredManufacturer || undefined,
        mode: 'single_action',
      });
      setCompiledIr(ir);
      setSingleResult(null);
      setNotice({
        kind: ir.executable ? 'ok' : 'err',
        text: ir.executable
          ? `Compiled UOIC-IR ${ir.irId} (${ir.selectedImplementation?.implementationId ?? 'resolved'}).`
          : `Compiled UOIC-IR ${ir.irId} — blocked: ${ir.blockingReasons?.[0] ?? 'not executable'}.`,
      });
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  };

  const handleExecuteSingle = async () => {
    setBusy('execute_single');
    setNotice(null);
    try {
      const res = await soscApi.executeSingleOperation({
        intentText: selectedOpKey ? undefined : intentText,
        operationKey: selectedOpKey || undefined,
        preferredManufacturerId: preferredManufacturer || undefined,
        explicitApprovalGranted: true,
        allowCompatibilityFallback: true,
      });
      setCompiledIr(res.ir);
      setSingleResult(res.execution);
      setNotice({
        kind: res.execution?.succeeded ? 'ok' : 'err',
        text: res.execution?.summary ?? 'Mode A execution finished.',
      });
      await loadOverview();
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  };

  const handleRunBenchmarks = async () => {
    setBusy('benchmarks');
    setNotice(null);
    try {
      const report = await soscApi.runOperationsBenchmarks(10);
      setBenchmarkResult(report);
      setNotice({
        kind: report.behavioralEquivalenceVerified ? 'ok' : 'err',
        text: `Live benchmarks completed (${report.iterations} iterations, cache speedup ${report.compilationAndCaching?.cacheSpeedupFactor}x, SSA reduction ${report.ssaOptimization?.instructionReductionPercent}%).`,
      });
      await loadOverview();
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  };

  const handleInvalidateCache = async () => {
    setBusy('invalidate_cache');
    setNotice(null);
    try {
      const res = await soscApi.invalidateOperationsCache('Operator requested Dynablock cache flush');
      setNotice({
        kind: 'ok',
        text: `Invalidated ${res.invalidatedCount ?? 0} cached Dynablock(s).`,
      });
      await loadOverview();
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  };

  const handleCreateRoutine = async () => {
    if (!routineName.trim()) {
      setNotice({ kind: 'err', text: 'Routine name is required.' });
      return;
    }
    setBusy('create_routine');
    setNotice(null);
    try {
      const trigger: Record<string, unknown> = { kind: routineTrigger };
      if (routineTrigger === 'scheduled_interval') trigger.intervalSeconds = routineIntervalSec;
      if (routineTrigger === 'event_triggered') trigger.eventTopic = routineEventTopic;
      if (routineTrigger === 'conditional_trigger') {
        trigger.condition = { metric: 'always_true' };
      }
      const created = await soscApi.createAutonomousRoutine({
        name: routineName.trim(),
        trigger,
        stopConditions: {
          maxExecutions: routineMaxExecutions > 0 ? routineMaxExecutions : undefined,
          maxConsecutiveFailures: 3,
        },
        steps: [
          {
            stepId: 'step_1',
            compileRequest: { operationKey: routineOpKey },
          },
        ],
        autoApproveStandard: routineAutoApprove,
      });
      setRoutineName('');
      setNotice({
        kind: 'ok',
        text: `Created routine "${created.name}" (${created.state}).`,
      });
      await loadOverview();
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  };

  const handleRoutineAction = async (
    routineId: string,
    action: 'approve' | 'run' | 'suspend' | 'resume' | 'revoke'
  ) => {
    setBusy(`${action}_${routineId}`);
    setNotice(null);
    try {
      if (action === 'approve') await soscApi.approveAutonomousRoutine(routineId);
      else if (action === 'run') await soscApi.runAutonomousRoutine(routineId);
      else if (action === 'suspend') await soscApi.suspendAutonomousRoutine(routineId);
      else if (action === 'resume') await soscApi.resumeAutonomousRoutine(routineId);
      else if (action === 'revoke') {
        await soscApi.revokeAutonomousRoutine(routineId, 'Operator revoked routine from EAC console.');
      }
      setNotice({ kind: 'ok', text: `Routine action "${action}" completed.` });
      await loadOverview();
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  };

  const handleEmitEvent = async () => {
    if (!emitTopic.trim()) return;
    setBusy('emit_event');
    setNotice(null);
    try {
      const res = await soscApi.emitOperationalEvent(emitTopic.trim(), { source: 'eac_console' });
      setNotice({
        kind: 'ok',
        text: `Emitted "${res.topic}" — triggered ${res.triggeredRuns?.length ?? 0} routine run(s).`,
      });
      await loadOverview();
    } catch (err) {
      setNotice({ kind: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  };

  if (loading && !overview) {
    return (
      <div className="bg-white border border-slate-200 rounded-md p-6 text-sm text-slate-600">
        Loading Universal Operational Intelligence state...
      </div>
    );
  }

  const layerA: any[] = overview?.catalogue?.layerAGenericOperations ?? [];
  const layerB: any[] = overview?.catalogue?.layerBManufacturerImplementations ?? [];
  const routines: any[] = overview?.routines ?? [];
  const history: any[] = overview?.recentHistory ?? [];
  const env = overview?.environment;
  const summary = overview?.summary;

  const filteredLayerB = layerB.filter((impl) => {
    if (!catalogueQuery.trim()) return true;
    const q = catalogueQuery.toLowerCase();
    return (
      impl.operationKey.toLowerCase().includes(q) ||
      impl.manufacturerName.toLowerCase().includes(q) ||
      impl.implementationId.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-5">
      {/* Header & Metrics Strip */}
      <div className="bg-white border border-slate-200 rounded-md p-4">
        <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Universal Operational Intelligence (UOIC · UECL · ARE)
            </h2>
            <p className="text-xs text-slate-600 mt-0.5">
              Unified intent compilation (UOIC-IR v{overview?.versions?.uoicIr ?? '1.0.0'}), compatibility execution
              through Central Brain &amp; URAL, and Mode A / Mode B routine management.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void loadOverview()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 rounded-md hover:bg-slate-50"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Refresh</span>
          </button>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pt-3 text-xs tabular-nums">
          <div>
            <div className="text-slate-500">Layer A Generic Ops</div>
            <div className="text-lg font-semibold text-slate-900">{summary?.genericOperationsCount ?? 0}</div>
          </div>
          <div>
            <div className="text-slate-500">Layer B Implementations</div>
            <div className="text-lg font-semibold text-slate-900">{summary?.manufacturerImplementationsCount ?? 0}</div>
          </div>
          <div>
            <div className="text-slate-500">Active Routines</div>
            <div className="text-lg font-semibold text-emerald-700">{summary?.activeRoutinesCount ?? 0}</div>
          </div>
          <div>
            <div className="text-slate-500">Pending / Paused / Revoked</div>
            <div className="text-lg font-semibold text-slate-900">
              {summary?.pendingApprovalRoutinesCount ?? 0} / {summary?.pausedDisconnectedRoutinesCount ?? 0} /{' '}
              {summary?.revokedRoutinesCount ?? 0}
            </div>
          </div>
        </div>

        {/* Six-state capability lifecycle legend */}
        <div className="mt-3 pt-2.5 border-t border-slate-100 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-600">
          <span className="font-medium text-slate-700">Capability Lifecycle States:</span>
          <span>
            <strong className="text-amber-700 font-mono">DECLARED</strong> (catalogue only, non-executable)
          </span>
          <span>
            <strong className="text-amber-700 font-mono">DISCOVERED</strong> (seen, unverified)
          </span>
          <span>
            <strong className="text-emerald-700 font-mono">AVAILABLE</strong> (reachable)
          </span>
          <span>
            <strong className="text-emerald-700 font-mono">VERIFIED</strong> (live-checked)
          </span>
          <span>
            <strong className="text-emerald-700 font-mono">AUTHORISED</strong> (verified + permitted)
          </span>
          <span>
            <strong className="text-red-700 font-mono">UNAVAILABLE</strong> (blocked/offline)
          </span>
        </div>
      </div>

      {notice ? (
        <div
          className={`px-3.5 py-2.5 rounded-md border text-xs ${
            notice.kind === 'ok'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
              : 'bg-red-50 border-red-200 text-red-800'
          }`}
        >
          {notice.text}
        </div>
      ) : null}

      {/* Sub-navigation */}
      <div className="flex flex-wrap items-center gap-1 border-b border-slate-200">
        {(
          [
            { id: 'compiler', label: 'UOIC Compiler & Mode A' },
            { id: 'routines', label: `Mode B Routines (${routines.length})` },
            { id: 'catalogue', label: `Two-Layer Catalogue (${layerA.length} / ${layerB.length})` },
            { id: 'environment', label: 'UECL Compatibility & Tiers 1–5' },
            { id: 'runtime_compat', label: 'FEX/Box64 Runtime & Benchmarks' },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setSection(tab.id)}
            className={`px-3 py-2 text-xs font-medium border-b-2 transition-colors ${
              section === tab.id
                ? 'border-blue-600 text-blue-700'
                : 'border-transparent text-slate-600 hover:text-slate-900'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* SECTION 1: UOIC Compiler & Mode A Execution */}
      {section === 'compiler' ? (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-white border border-slate-200 rounded-md p-4 space-y-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
              <Terminal className="h-4 w-4 text-blue-600" />
              <span>Compile Operational Intent (UOIC) &amp; Execute Mode A</span>
            </div>

            <div className="space-y-1">
              <label className="block text-xs font-medium text-slate-700">Natural-Language Intent</label>
              <input
                type="text"
                value={intentText}
                onChange={(e) => {
                  setIntentText(e.target.value);
                  setSelectedOpKey('');
                }}
                placeholder="e.g. inspect host runtime environment, read siemens plc registers, verify sdim attestation"
                className="w-full px-3 py-1.5 text-xs border border-slate-300 rounded-md focus:outline-none focus:border-blue-500"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="block text-xs font-medium text-slate-700">Or Select Layer A Operation</label>
                <select
                  value={selectedOpKey}
                  onChange={(e) => setSelectedOpKey(e.target.value)}
                  className="w-full px-2.5 py-1.5 text-xs border border-slate-300 rounded-md bg-white"
                >
                  <option value="">Resolve from intent text</option>
                  {layerA.map((op) => (
                    <option key={op.operationKey} value={op.operationKey}>
                      {op.operationKey} — {op.title}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1">
                <label className="block text-xs font-medium text-slate-700">Preferred Manufacturer (Optional)</label>
                <input
                  type="text"
                  value={preferredManufacturer}
                  onChange={(e) => setPreferredManufacturer(e.target.value)}
                  placeholder="e.g. siemens, rockwell, linux, samsung"
                  className="w-full px-2.5 py-1.5 text-xs border border-slate-300 rounded-md"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button
                type="button"
                disabled={busy !== null}
                onClick={() => void handleCompile()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-800 border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-50"
              >
                <Cpu className="h-3.5 w-3.5" />
                <span>{busy === 'compile' ? 'Compiling...' : 'Compile to UOIC-IR (Dry Run)'}</span>
              </button>
              <button
                type="button"
                disabled={busy !== null}
                onClick={() => void handleExecuteSingle()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-700 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                <span>{busy === 'execute_single' ? 'Executing...' : 'Execute Single Action (Mode A)'}</span>
              </button>
            </div>
          </div>

          <div className="bg-white border border-slate-200 rounded-md p-4 space-y-3">
            <div className="text-sm font-semibold text-slate-900">Compiled UOIC-IR &amp; Verification Outcome</div>
            {!compiledIr ? (
              <p className="text-xs text-slate-500">
                Compile an intent to inspect the platform-independent UOIC-IR v1.0, authorization check, URAL resource
                arbitration preview, and alternative pathways before execution.
              </p>
            ) : (
              <div className="space-y-2.5 text-xs">
                <div className="grid grid-cols-2 gap-2 border-b border-slate-100 pb-2">
                  <div>
                    <span className="text-slate-500">Operation:</span>{' '}
                    <span className="font-mono text-slate-900">{compiledIr.genericOperation?.operationKey}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Executable:</span>{' '}
                    <span className={`font-semibold ${compiledIr.executable ? 'text-emerald-700' : 'text-red-700'}`}>
                      {compiledIr.executable ? 'YES' : 'BLOCKED'}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">Layer B Impl:</span>{' '}
                    <span className="font-mono text-slate-900">
                      {compiledIr.selectedImplementation?.implementationId ?? 'none'}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">State / Tier:</span>{' '}
                    <span className={`font-medium ${stateTone(compiledIr.selectedTarget?.capabilityState)}`}>
                      {compiledIr.selectedTarget?.capabilityState} · Tier {compiledIr.executionPathway?.integrationTier}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">URAL Resource:</span>{' '}
                    <span className="font-mono text-slate-800">{compiledIr.executionPathway?.resourceKey}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Provenance:</span>{' '}
                    <span className="font-mono text-slate-800">{compiledIr.selectedTarget?.provenanceLevel}</span>
                  </div>
                  {compiledIr.translationBackend ? (
                    <div>
                      <span className="text-slate-500">Backend:</span>{' '}
                      <span className="font-mono text-slate-800">
                        {compiledIr.translationBackend.selectedBackendId} ({compiledIr.translationBackend.executionPathwayMode})
                      </span>
                    </div>
                  ) : null}
                  {compiledIr.ssaProgram ? (
                    <div>
                      <span className="text-slate-500">UOIC-SSA v{compiledIr.ssaProgram.ssaVersion}:</span>{' '}
                      <span className="font-mono text-slate-800">
                        {compiledIr.ssaProgram.totalInstructionsBeforeOpt} -&gt; {compiledIr.ssaProgram.totalInstructionsAfterOpt} ops ·{' '}
                        {compiledIr.ssaProgram.primaryDomain} ·{' '}
                        {compiledIr.ssaValidation?.valid ? 'SSA VALID' : 'SSA INVALID'}
                      </span>
                    </div>
                  ) : null}
                  <div>
                    <span className="text-slate-500">Authority / Approval:</span>{' '}
                    <span className="font-mono text-slate-800">
                      {compiledIr.executionPathway?.requiredAuthority} ·{' '}
                      {compiledIr.executionPathway?.requiresExplicitApproval ? 'Approval Required' : 'Standard'}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">Auth Gate (SDIM/DACP):</span>{' '}
                    <span className={compiledIr.authorizationCheck?.authorized ? 'text-emerald-700 font-medium' : 'text-red-700 font-medium'}>
                      {compiledIr.authorizationCheck?.authorized ? 'AUTHORIZED' : 'DENIED'} (SDIM:{' '}
                      {compiledIr.authorizationCheck?.sdimLifecycleState ?? 'n/a'})
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">URAL Preview:</span>{' '}
                    <span className="font-mono text-slate-800">
                      {compiledIr.resourceArbitrationPreview?.advisoryPolicy ?? 'serialized'} ·{' '}
                      {compiledIr.resourceArbitrationPreview?.activeLeaseCount ?? 0} active lease(s)
                      {compiledIr.resourceArbitrationPreview?.currentlyFenced ? ' · FENCED' : ''}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">IR Seal (SHA-256):</span>{' '}
                    <span className="font-mono text-slate-700" title={compiledIr.irIntegritySha256}>
                      {compiledIr.irIntegritySha256 ? `${String(compiledIr.irIntegritySha256).slice(0, 16)}…` : 'unsealed'}
                    </span>
                  </div>
                </div>

                {compiledIr.alternativePathways?.length > 0 ? (
                  <div className="bg-slate-50 border border-slate-200 rounded p-2 space-y-1">
                    <div className="font-medium text-slate-700">
                      Alternative Pathways ({compiledIr.alternativePathways.length})
                    </div>
                    <div className="space-y-0.5 text-[11px]">
                      {compiledIr.alternativePathways.slice(0, 4).map((alt: any) => (
                        <div key={alt.implementationId} className="flex items-center justify-between gap-2">
                          <span className="font-mono text-slate-800 truncate">
                            {alt.implementationId} (Tier {alt.integrationTier})
                          </span>
                          <span className={`font-mono ${stateTone(alt.capabilityState)}`}>
                            {alt.capabilityState}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null}

                {compiledIr.blockingReasons?.length > 0 ? (
                  <div className="text-red-700 bg-red-50 border border-red-200 rounded p-2">
                    <div className="font-medium">Blocking Reasons:</div>
                    <ul className="list-disc pl-4 mt-1 space-y-0.5">
                      {compiledIr.blockingReasons.map((r: string, i: number) => (
                        <li key={i}>{r}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}

                <details className="border border-slate-200 rounded">
                  <summary className="px-2.5 py-1.5 text-[11px] font-medium text-slate-700 cursor-pointer bg-slate-50">
                    Inspect Full Compiled UOIC-IR v{compiledIr.irVersion} JSON
                  </summary>
                  <pre className="p-2 text-[11px] font-mono overflow-x-auto max-h-48 bg-white">
                    {JSON.stringify(compiledIr, null, 2)}
                  </pre>
                </details>

                {singleResult ? (
                  <div className="border-t border-slate-200 pt-2 space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-slate-900">Mode A Verification Result</span>
                      <span className={`font-mono font-medium ${stateTone(singleResult.status)}`}>
                        {singleResult.status} · {singleResult.durationMs}ms · {singleResult.verification?.provenanceLevel}
                      </span>
                    </div>
                    <div className="text-slate-700">{singleResult.verification?.summary}</div>
                    {singleResult.verification?.provenanceLevel === 'simulated' ? (
                      <div className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 rounded px-2 py-1">
                        Host-compiled / simulated evidence only — no live physical target hardware exchange verified.
                      </div>
                    ) : null}
                    <div className="font-mono text-[11px] text-slate-500 truncate">
                      SHA-256: {singleResult.verification?.outputDigestSha256}
                    </div>
                    {singleResult.output ? (
                      <pre className="bg-slate-50 border border-slate-200 rounded p-2 text-[11px] font-mono overflow-x-auto max-h-40">
                        {JSON.stringify(singleResult.output, null, 2)}
                      </pre>
                    ) : null}
                  </div>
                ) : null}
              </div>
            )}
          </div>
        </div>
      ) : null}

      {/* SECTION 2: Mode B Autonomous Routines */}
      {section === 'routines' ? (
        <div className="space-y-4">
          <div className="bg-white border border-slate-200 rounded-md p-4 space-y-3">
            <div className="text-sm font-semibold text-slate-900">Create Autonomous Routine (Mode B)</div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
              <div className="space-y-1">
                <label className="block font-medium text-slate-700">Routine Name</label>
                <input
                  type="text"
                  value={routineName}
                  onChange={(e) => setRoutineName(e.target.value)}
                  placeholder="Host Telemetry Health Sweep"
                  className="w-full px-2.5 py-1.5 border border-slate-300 rounded-md"
                />
              </div>
              <div className="space-y-1">
                <label className="block font-medium text-slate-700">Layer A Operation</label>
                <select
                  value={routineOpKey}
                  onChange={(e) => setRoutineOpKey(e.target.value)}
                  className="w-full px-2.5 py-1.5 border border-slate-300 rounded-md bg-white"
                >
                  {layerA
                    .filter((op) => op.supportsRoutineMode)
                    .map((op) => (
                      <option key={op.operationKey} value={op.operationKey}>
                        {op.operationKey}
                      </option>
                    ))}
                </select>
              </div>
              <div className="space-y-1">
                <label className="block font-medium text-slate-700">Trigger Kind</label>
                <select
                  value={routineTrigger}
                  onChange={(e) => setRoutineTrigger(e.target.value as any)}
                  className="w-full px-2.5 py-1.5 border border-slate-300 rounded-md bg-white"
                >
                  <option value="scheduled_interval">Scheduled Interval</option>
                  <option value="event_triggered">Event Triggered</option>
                  <option value="conditional_trigger">Conditional Trigger</option>
                  <option value="manual_sequence">Manual Sequence</option>
                </select>
              </div>
              {routineTrigger === 'scheduled_interval' ? (
                <div className="space-y-1">
                  <label className="block font-medium text-slate-700">Interval (seconds)</label>
                  <input
                    type="number"
                    min={5}
                    value={routineIntervalSec}
                    onChange={(e) => setRoutineIntervalSec(Number(e.target.value) || 60)}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded-md"
                  />
                </div>
              ) : null}
              {routineTrigger === 'event_triggered' ? (
                <div className="space-y-1">
                  <label className="block font-medium text-slate-700">Event Topic</label>
                  <input
                    type="text"
                    value={routineEventTopic}
                    onChange={(e) => setRoutineEventTopic(e.target.value)}
                    className="w-full px-2.5 py-1.5 border border-slate-300 rounded-md"
                  />
                </div>
              ) : null}
              <div className="space-y-1">
                <label className="block font-medium text-slate-700">Max Executions Stop Limit</label>
                <input
                  type="number"
                  min={1}
                  value={routineMaxExecutions}
                  onChange={(e) => setRoutineMaxExecutions(Number(e.target.value) || 10)}
                  className="w-full px-2.5 py-1.5 border border-slate-300 rounded-md"
                />
              </div>
              <div className="flex items-end pb-1">
                <label className="inline-flex items-center gap-2 text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={routineAutoApprove}
                    onChange={(e) => setRoutineAutoApprove(e.target.checked)}
                  />
                  <span>Auto-approve standard read-only routine</span>
                </label>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <button
                type="button"
                disabled={busy !== null}
                onClick={() => void handleCreateRoutine()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-700 disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>Create Autonomous Routine</span>
              </button>

              <div className="flex items-center gap-2">
                <input
                  type="text"
                  value={emitTopic}
                  onChange={(e) => setEmitTopic(e.target.value)}
                  placeholder="Event topic"
                  className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md w-44"
                />
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() => void handleEmitEvent()}
                  className="px-3 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 rounded-md hover:bg-slate-50"
                >
                  Emit Event
                </button>
              </div>
            </div>
          </div>

          {/* Routines Table */}
          <div className="bg-white border border-slate-200 rounded-md overflow-hidden">
            <div className="px-4 py-2.5 border-b border-slate-200 flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-900">Managed Autonomous Routines</span>
              <span className="text-[11px] text-slate-500">
                Background layer: {overview?.backgroundService?.serviceMechanism ?? 'in_process_persistent_scheduler'}
              </span>
            </div>
            {routines.length === 0 ? (
              <div className="p-4 text-xs text-slate-500">No autonomous routines created yet.</div>
            ) : (
              <div className="divide-y divide-slate-200">
                {routines.map((r) => (
                  <div key={r.routineId} className="p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs">
                    <div className="space-y-0.5 min-w-0">
                      <div className="font-semibold text-slate-900">
                        {r.name}{' '}
                        <span className={`font-mono font-normal ml-2 ${stateTone(r.state)}`}>{r.state}</span>
                      </div>
                      <div className="text-slate-600">
                        Trigger: {r.trigger?.kind}
                        {r.trigger?.intervalSeconds ? ` (${r.trigger.intervalSeconds}s)` : ''}
                        {r.trigger?.eventTopic ? ` (${r.trigger.eventTopic})` : ''} · Runs: {r.totalRuns} (
                        {r.successfulRuns} ok / {r.failedRuns} failed)
                      </div>
                      <div className="text-[11px] text-slate-500">{r.statusNote}</div>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {r.state === 'pending_approval' ? (
                        <button
                          type="button"
                          disabled={busy !== null}
                          onClick={() => void handleRoutineAction(r.routineId, 'approve')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-emerald-700 border border-emerald-300 rounded hover:bg-emerald-50"
                        >
                          <Check className="h-3 w-3" />
                          <span>Approve</span>
                        </button>
                      ) : null}
                      {r.state === 'active' ? (
                        <>
                          <button
                            type="button"
                            disabled={busy !== null}
                            onClick={() => void handleRoutineAction(r.routineId, 'run')}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-blue-700 border border-blue-300 rounded hover:bg-blue-50"
                          >
                            <Play className="h-3 w-3" />
                            <span>Run Now</span>
                          </button>
                          <button
                            type="button"
                            disabled={busy !== null}
                            onClick={() => void handleRoutineAction(r.routineId, 'suspend')}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-700 border border-slate-300 rounded hover:bg-slate-50"
                          >
                            <Square className="h-3 w-3" />
                            <span>Suspend</span>
                          </button>
                        </>
                      ) : null}
                      {r.state === 'suspended' ? (
                        <button
                          type="button"
                          disabled={busy !== null}
                          onClick={() => void handleRoutineAction(r.routineId, 'resume')}
                          className="px-2.5 py-1 text-xs font-medium text-blue-700 border border-blue-300 rounded hover:bg-blue-50"
                        >
                          Resume
                        </button>
                      ) : null}
                      {r.state !== 'revoked_terminated' ? (
                        <button
                          type="button"
                          disabled={busy !== null}
                          onClick={() => void handleRoutineAction(r.routineId, 'revoke')}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-red-700 border border-red-300 rounded hover:bg-red-50"
                        >
                          <ShieldOff className="h-3 w-3" />
                          <span>Revoke</span>
                        </button>
                      ) : null}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {history.length > 0 ? (
            <div className="bg-white border border-slate-200 rounded-md overflow-hidden">
              <div className="px-4 py-2.5 border-b border-slate-200 flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-900">
                  Routine Execution History, Failures &amp; Verification ({history.length})
                </span>
                <span className="text-[11px] text-slate-500">Showing latest 15 runs</span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                    <tr>
                      <th className="px-3 py-2 font-medium">Run</th>
                      <th className="px-3 py-2 font-medium">Trigger</th>
                      <th className="px-3 py-2 font-medium">Status</th>
                      <th className="px-3 py-2 font-medium">Steps / Verified</th>
                      <th className="px-3 py-2 font-medium">Duration</th>
                      <th className="px-3 py-2 font-medium">Summary / Recovery</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {history.slice(0, 15).map((h) => {
                      const steps: any[] = h.stepResults ?? [];
                      const verifiedCount = steps.filter((s) => s.verified).length;
                      const firstErr = steps.find((s) => s.errorCode)?.errorCode;
                      return (
                        <tr key={h.runId} className="hover:bg-slate-50">
                          <td className="px-3 py-2 font-mono text-slate-600 whitespace-nowrap">
                            #{h.runNumber} · {String(h.routineId).slice(-6)}
                          </td>
                          <td className="px-3 py-2 font-mono text-slate-600">{h.triggerReason}</td>
                          <td className={`px-3 py-2 font-mono font-medium whitespace-nowrap ${stateTone(h.status)}`}>
                            {h.status}
                          </td>
                          <td className="px-3 py-2 tabular-nums text-slate-700 whitespace-nowrap">
                            {verifiedCount}/{steps.length} verified{firstErr ? ` (${firstErr})` : ''}
                          </td>
                          <td className="px-3 py-2 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                            {h.durationMs}ms
                          </td>
                          <td className="px-3 py-2 text-slate-700">{h.summary}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          ) : null}
        </div>
      ) : null}

      {/* SECTION 3: Two-Layer Catalogue */}
      {section === 'catalogue' ? (
        <div className="bg-white border border-slate-200 rounded-md overflow-hidden">
          <div className="p-3.5 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-semibold text-slate-900">
              Layer A Generic Operations -&gt; Layer B Manufacturer Implementations
            </div>
            <input
              type="text"
              value={catalogueQuery}
              onChange={(e) => setCatalogueQuery(e.target.value)}
              placeholder="Filter by operation, manufacturer, or ID..."
              className="px-2.5 py-1 text-xs border border-slate-300 rounded-md w-64"
            />
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th className="px-3 py-2 font-medium">Layer A Operation</th>
                  <th className="px-3 py-2 font-medium">Layer B Manufacturer</th>
                  <th className="px-3 py-2 font-medium">Method</th>
                  <th className="px-3 py-2 font-medium">Tier</th>
                  <th className="px-3 py-2 font-medium">Authority &amp; Permissions</th>
                  <th className="px-3 py-2 font-medium">Compatibility</th>
                  <th className="px-3 py-2 font-medium">Provenance</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredLayerB.map((impl) => (
                  <tr key={impl.implementationId} className="hover:bg-slate-50">
                    <td className="px-3 py-2 font-mono text-slate-900">{impl.operationKey}</td>
                    <td className="px-3 py-2 text-slate-800">{impl.manufacturerName}</td>
                    <td className="px-3 py-2 font-mono text-slate-600">{impl.executionMethod}</td>
                    <td className="px-3 py-2 tabular-nums text-slate-700">Tier {impl.integrationTier}</td>
                    <td className="px-3 py-2 font-mono text-[11px] text-slate-600">
                      <div>{impl.requiredAuthority}</div>
                      {impl.requiredPermissions?.length > 0 ? (
                        <div className="text-slate-500">{impl.requiredPermissions.join(', ')}</div>
                      ) : null}
                    </td>
                    <td className={`px-3 py-2 font-medium ${stateTone(impl.compatibilityStatus)}`}>
                      {impl.compatibilityStatus}
                    </td>
                    <td className="px-3 py-2 font-mono text-slate-600">{impl.provenanceLevel}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}

      {/* SECTION 4: UECL Target Environment & Progressive Tiers 1-5 */}
      {section === 'environment' && env ? (
        <div className="space-y-4">
          <div className="bg-white border border-slate-200 rounded-md p-4 grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
            <div>
              <div className="text-slate-500">Host / Target</div>
              <div className="font-semibold text-slate-900">{env.displayName}</div>
            </div>
            <div>
              <div className="text-slate-500">OS &amp; Architecture</div>
              <div className="font-mono text-slate-900">
                {env.osPlatform} / {env.cpuArch} ({env.osVersion})
              </div>
            </div>
            <div>
              <div className="text-slate-500">Provenance Level</div>
              <div className="font-mono text-slate-900">{env.provenanceLevel}</div>
            </div>
          </div>

          <div className="bg-white border border-slate-200 rounded-md overflow-hidden">
            <div className="px-4 py-2.5 border-b border-slate-200 text-xs font-semibold text-slate-900">
              Progressive Integration Tiers (1 -&gt; 5)
            </div>
            <div className="divide-y divide-slate-100 text-xs">
              {(env.progressiveIntegrationTiers ?? []).map((t: any) => (
                <div key={t.tier} className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="font-semibold text-slate-900">
                      Tier {t.tier}: {t.name}
                    </div>
                    <div className="text-slate-600 mt-0.5">{t.evidence}</div>
                  </div>
                  <div className="text-right font-mono">
                    <div className={t.available ? 'text-emerald-700 font-medium' : 'text-slate-500'}>
                      {t.available ? 'AVAILABLE' : 'UNAVAILABLE'}
                    </div>
                    <div className="text-[11px] text-slate-500">{t.provenanceLevel}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      ) : null}

      {/* SECTION 5: FEX-Emu & Box64 Runtime Architecture, Cache, Bridges, Profiles & Live Benchmarks */}
      {section === 'runtime_compat' ? (
        <div className="space-y-4">
          <div className="bg-white border border-slate-200 rounded-md p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">
                  Multi-Domain Translation Backends, Dynablock Cache &amp; Live Benchmarks
                </h3>
                <p className="text-xs text-slate-600 mt-0.5">
                  Clean-room FEX-Emu SSA IR (v{overview?.versions?.uoicSsa ?? '1.0.0'}) + Box64 Dynablock caching,
                  native forwarding bridges, hierarchical compatibility profiles, and live host CPU ISA detection.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() => void handleInvalidateCache()}
                  className="px-3 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 rounded-md hover:bg-slate-50 disabled:opacity-50"
                >
                  Invalidate Dynablock Cache
                </button>
                <button
                  type="button"
                  disabled={busy !== null}
                  onClick={() => void handleRunBenchmarks()}
                  className="px-3 py-1.5 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-700 disabled:opacity-50"
                >
                  {busy === 'benchmarks' ? 'Running Benchmarks…' : 'Run Live Benchmarks'}
                </button>
              </div>
            </div>

            {/* Cache + Host CPU summary strip */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2 border-t border-slate-200 text-xs tabular-nums">
              <div>
                <div className="text-slate-500">Dynablocks Cached</div>
                <div className="font-semibold text-slate-900">
                  {overview?.translationCache?.stats?.entryCount ?? 0} / {overview?.translationCache?.stats?.maxEntries ?? 256}
                </div>
              </div>
              <div>
                <div className="text-slate-500">Cache Hit Rate</div>
                <div className="font-semibold text-slate-900">
                  {Math.round((overview?.translationCache?.stats?.hitRate ?? 0) * 100)}% (
                  {overview?.translationCache?.stats?.hits ?? 0}H / {overview?.translationCache?.stats?.misses ?? 0}M)
                </div>
              </div>
              <div>
                <div className="text-slate-500">Host ISA / Vector Width</div>
                <div className="font-mono font-semibold text-slate-900">
                  {overview?.hostCpuFeatures?.hostArch ?? 'x64'} · {overview?.hostCpuFeatures?.vectorWidthBits ?? 128}-bit
                </div>
              </div>
              <div>
                <div className="text-slate-500">Native Bridges Live</div>
                <div className="font-semibold text-emerald-700">
                  {summary?.nativeBridgesAvailableCount ?? 0} / {(overview?.nativeBridges ?? []).length}
                </div>
              </div>
            </div>

            {benchmarkResult ? (
              <div className="bg-slate-50 border border-slate-200 rounded-md p-3 space-y-2 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-slate-900">
                    Measured Host Benchmark Results ({benchmarkResult.iterations} iterations · {benchmarkResult.hostArch})
                  </span>
                  <span
                    className={`font-mono font-medium ${
                      benchmarkResult.behavioralEquivalenceVerified ? 'text-emerald-700' : 'text-red-700'
                    }`}
                  >
                    {benchmarkResult.behavioralEquivalenceVerified
                      ? 'BEHAVIORAL EQUIVALENCE VERIFIED (SHA-256 MATCH)'
                      : 'EQUIVALENCE MISMATCH'}
                  </span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 tabular-nums">
                  <div>
                    <span className="text-slate-500">Cold vs Warm Cache:</span>{' '}
                    <span className="font-mono text-slate-900">
                      {benchmarkResult.compilationAndCaching?.coldCompileAvgMs}ms -&gt;{' '}
                      {benchmarkResult.compilationAndCaching?.warmCacheLookupAvgMs}ms (
                      {benchmarkResult.compilationAndCaching?.cacheSpeedupFactor}x)
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">SSA Optimization:</span>{' '}
                    <span className="font-mono text-slate-900">
                      {benchmarkResult.ssaOptimization?.unoptimizedInstructionCount} -&gt;{' '}
                      {benchmarkResult.ssaOptimization?.optimizedInstructionCount} ops (
                      -{benchmarkResult.ssaOptimization?.instructionReductionPercent}%)
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">Heap Delta:</span>{' '}
                    <span className="font-mono text-slate-900">
                      {Math.round((benchmarkResult.memoryDeltaBytes ?? 0) / 1024)} KB
                    </span>
                  </div>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-[11px] font-mono">
                    <thead className="text-slate-500 border-b border-slate-200">
                      <tr>
                        <th className="py-1 pr-3">Backend</th>
                        <th className="py-1 pr-3">Avg Latency</th>
                        <th className="py-1 pr-3">Status</th>
                        <th className="py-1">Output SHA-256</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200">
                      {(benchmarkResult.backendComparison ?? []).map((b: any) => (
                        <tr key={b.backendId}>
                          <td className="py-1 pr-3 text-slate-900">{b.backendId}</td>
                          <td className="py-1 pr-3 text-slate-700">{b.avgLatencyMs} ms</td>
                          <td className={`py-1 pr-3 ${b.succeeded ? 'text-emerald-700' : 'text-red-700'}`}>
                            {b.succeeded ? 'OK' : 'FAIL'}
                          </td>
                          <td className="py-1 text-slate-600">{String(b.outputDigestSha256 ?? '').slice(0, 24)}…</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <p className="text-[11px] text-slate-600">{benchmarkResult.honestScopeNote}</p>
              </div>
            ) : null}
          </div>

          {/* Pluggable Translation Backends & Native Bridges */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-white border border-slate-200 rounded-md overflow-hidden">
              <div className="px-4 py-2.5 border-b border-slate-200 text-xs font-semibold text-slate-900">
                Pluggable Translation Backends ({(overview?.translationBackends ?? []).length})
              </div>
              <div className="divide-y divide-slate-100 text-xs">
                {(overview?.translationBackends ?? []).map((b: any) => (
                  <div key={b.backendId} className="px-4 py-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-900">{b.backendId}</span>
                      <span className="text-[11px] font-mono text-slate-500">
                        {b.inspiration} · {b.compilationStrategy}
                      </span>
                    </div>
                    <p className="text-slate-600 mt-0.5">{b.description}</p>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-white border border-slate-200 rounded-md overflow-hidden">
              <div className="px-4 py-2.5 border-b border-slate-200 text-xs font-semibold text-slate-900">
                Native Forwarding &amp; Guest-to-Host Bridges ({(overview?.nativeBridges ?? []).length})
              </div>
              <div className="divide-y divide-slate-100 text-xs">
                {(overview?.nativeBridges ?? []).map((br: any) => (
                  <div key={br.bridgeId} className="px-4 py-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-slate-900">{br.bridgeId}</span>
                      <span
                        className={`font-mono text-[11px] font-medium ${
                          br.availableOnLiveHost ? 'text-emerald-700' : 'text-amber-700'
                        }`}
                      >
                        {br.availableOnLiveHost ? `LIVE (${br.invocationCount} calls)` : 'UNAVAILABLE ON HOST'}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-600 mt-0.5">
                      {br.domain} · {br.abiBoundary}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Hierarchical Compatibility Profiles */}
          <div className="bg-white border border-slate-200 rounded-md overflow-hidden">
            <div className="px-4 py-2.5 border-b border-slate-200 text-xs font-semibold text-slate-900">
              Runtime Compatibility Profiles (Global &lt; Architecture &lt; Target &lt; Operation)
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                  <tr>
                    <th className="px-3 py-2 font-medium">Profile ID</th>
                    <th className="px-3 py-2 font-medium">Scope</th>
                    <th className="px-3 py-2 font-medium">Match Pattern</th>
                    <th className="px-3 py-2 font-medium">Settings</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {(overview?.compatibilityProfiles ?? []).map((p: any) => (
                    <tr key={p.profileId}>
                      <td className="px-3 py-2 font-mono text-slate-900">{p.profileId}</td>
                      <td className="px-3 py-2 font-mono text-slate-700">{p.scope}</td>
                      <td className="px-3 py-2 font-mono text-slate-700">{p.matchPattern}</td>
                      <td className="px-3 py-2 font-mono text-[11px] text-slate-600">
                        {JSON.stringify(p.settings)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
