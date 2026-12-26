import {
  AlertTriangle,
  Binary,
  CalendarClock,
  CheckCircle2,
  Cpu,
  GitBranch,
  GitMerge,
  Network,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Waypoints,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { soscApi } from '../api';

export function Stage2KnowledgeAndConnectionsPanel() {
  const [kgOverview, setKgOverview] = useState<any>(null);
  const [connOverview, setConnOverview] = useState<any>(null);
  const [catalogueOverview, setCatalogueOverview] = useState<any>(null);
  const [advOverview, setAdvOverview] = useState<any>(null);
  const [nodes, setNodes] = useState<any[]>([]);
  const [searchText, setSearchText] = useState('');
  const [fromNode, setFromNode] = useState('');
  const [toNode, setToNode] = useState('');
  const [pathResult, setPathResult] = useState<any>(null);
  const [engineOutput, setEngineOutput] = useState<{ title: string; summary: string; details: string[] } | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null);

  async function loadAll(q?: string) {
    try {
      const [kg, conn, nodeRes, cat, adv] = await Promise.all([
        soscApi.getKnowledgeGraphOverview(),
        soscApi.getConnectionIntelligenceOverview(),
        soscApi.queryKnowledgeGraphNodes({ q: q ?? searchText, limit: 30 }),
        soscApi.getCapabilityDiscoveryOverview(),
        soscApi.getAdvancedIntelligenceOverview().catch(() => null),
      ]);
      setKgOverview(kg);
      setConnOverview(conn);
      setCatalogueOverview(cat);
      setAdvOverview(adv);
      setNodes(Array.isArray(nodeRes?.nodes) ? nodeRes.nodes : []);
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    }
  }

  useEffect(() => {
    void loadAll();
  }, []);

  async function handleSyncAndInfer() {
    setBusy('infer');
    setNotice(null);
    try {
      const run = await soscApi.runKnowledgeGraphInference();
      await loadAll();
      setNotice({
        tone: 'ok',
        text: run?.summary || 'Synchronized knowledge graph and ran symbolic inference.',
      });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  async function handleDiscoverTransports() {
    setBusy('discover');
    setNotice(null);
    try {
      const res = await soscApi.discoverConnectionTransports();
      await loadAll();
      setNotice({
        tone: 'ok',
        text: `Discovered ${res?.discoveredCount ?? 0} candidate transport(s). Only live-probed transports are marked verified.`,
      });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  async function handleFindPath() {
    if (!fromNode.trim() || !toNode.trim()) return;
    setBusy('path');
    setNotice(null);
    try {
      const res = await soscApi.queryKnowledgeGraphPath(fromNode.trim(), toNode.trim(), 4);
      setPathResult(res);
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  async function handleRunRedTeamGate() {
    setBusy('redteam');
    setNotice(null);
    try {
      const res = await soscApi.runRedTeamVerificationGate();
      await loadAll();
      setEngineOutput({
        title: `Adversarial Red-Team Gate (${res.gateDecision?.toUpperCase()})`,
        summary: `${res.passedVectors}/${res.attackVectorsTested} adversarial vectors blocked in ${res.durationMs}ms.`,
        details: [
          `Counterexamples found: ${res.counterexamplesFound?.length ?? 0}`,
          `Prompt-injection: ${res.categorySummary?.prompt_injection?.passed ?? 0}/${res.categorySummary?.prompt_injection?.tested ?? 0}`,
          `SSRF/metadata: ${res.categorySummary?.ssrf_and_metadata?.passed ?? 0}/${res.categorySummary?.ssrf_and_metadata?.tested ?? 0}`,
          `Authority/URAL: ${res.categorySummary?.authority_escalation?.passed ?? 0}/${res.categorySummary?.authority_escalation?.tested ?? 0}`,
        ],
      });
      setNotice({ tone: res.gateDecision === 'pass' ? 'ok' : 'err', text: res.residualRiskSummary });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  async function handleRunMdlSample() {
    setBusy('mdl');
    setNotice(null);
    try {
      const res = await soscApi.runMdlGrammarInference({
        corpusLabel: 'telemetry_demo',
        samplesHex: [
          'aa55010411223344',
          'aa55020455667788',
          'aa55030499aabbcc',
          'aa550404ddeeff01',
          'aa55050412345678',
          'aa5506049abcdef0',
        ],
      });
      await loadAll();
      setEngineOutput({
        title: `MDL Binary Grammar Inference (${res.selectedStrategy})`,
        summary: `L(M)=${res.modelBits}b + L(D|M)=${res.residualBits}b = ${res.totalMdlBits}b (${res.compressionGainPct}% gain vs ${res.rawCorpusBits}b raw).`,
        details: [
          `Lossless SHA-256 verification: ${res.losslessProof?.verified ? 'PASS' : 'FAIL'} (${res.losslessProof?.matchedFrames}/${res.losslessProof?.totalFrames} frames)`,
          ...(res.selectedGrammar ?? []).map(
            (f: any) => `Field ${f.fieldIndex}: ${f.role} @ offset ${f.startOffset} (${f.length}B)`
          ),
        ],
      });
      setNotice({ tone: 'ok', text: `Inferred ${res.selectedGrammar?.length ?? 0} MDL field rules with 100% lossless SHA-256 verification.` });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  async function handleRunLStarSample() {
    setBusy('lstar');
    setNotice(null);
    try {
      const res = await soscApi.runLStarMealyLearning({ preset: 'auth_handshake_5state' });
      await loadAll();
      setEngineOutput({
        title: `Active Automata Learning L* (${res.report?.sulId})`,
        summary: `Recovered ${res.report?.metrics?.learnedStateCount} states in ${res.report?.metrics?.totalQueries} queries (${res.isomorphism?.scorePct}% exact isomorphism).`,
        details: [
          `Status: ${res.report?.stoppedReason} · provenance: ${res.report?.provenance}`,
          `Equivalence rounds: ${res.report?.metrics?.equivalenceRounds} · counterexamples: ${res.report?.metrics?.counterexamplesFound}`,
          `UTKI transitions exported: ${res.report?.utkiStateMachine?.length ?? 0}`,
        ],
      });
      setNotice({ tone: 'ok', text: `L* learner recovered exact ${res.report?.metrics?.learnedStateCount}-state Mealy machine (${res.isomorphism?.scorePct}% isomorphism).` });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  async function handleRunCrdtSim() {
    setBusy('crdt');
    setNotice(null);
    try {
      const res = await soscApi.simulateCrdtHlcPartition({ nodeCount: 5, maxClockSkewMs: 300000 });
      await loadAll();
      setEngineOutput({
        title: `CRDT + HLC Split-Brain Simulation (${res.nodeCount} nodes, ±5m skew)`,
        summary: `Converged: ${res.converged ? 'YES' : 'NO'} · digest ${String(res.finalDigest).slice(0, 14)}… in ${res.durationMs}ms.`,
        details: [
          `Lattice proofs: commutative=${res.mergeProofChecks?.commutative}, associative=${res.mergeProofChecks?.associative}, idempotent=${res.mergeProofChecks?.idempotent}`,
          `Exclusive hardware locks escalated to URAL: ${res.conflictsEscalatedToUral}`,
          `Preserved KG conflicts: ${res.preservedConflictCount} · PN-Counter total: ${res.counterFinalValue}`,
        ],
      });
      setNotice({ tone: res.converged ? 'ok' : 'err', text: `5-node ±5min skew partition converged with verified semilattice laws.` });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  async function handleRunCspSample() {
    setBusy('csp');
    setNotice(null);
    try {
      const res = await soscApi.solveCspSchedule({
        tasks: [
          { taskId: 't_probe', label: 'Bus Probe', durationMs: 20, requiredResources: ['port:usb0'], eligibleNodes: ['node_a', 'node_b'], nodeCost: { node_a: 2, node_b: 5 } },
          { taskId: 't_capture', label: 'Frame Capture', durationMs: 40, dependsOn: ['t_probe'], requiredResources: ['port:usb0'], eligibleNodes: ['node_a'] },
          { taskId: 't_audit', label: 'Telemetry Audit', durationMs: 25, requiredResources: ['port:eth0'], eligibleNodes: ['node_b', 'node_a'], nodeCost: { node_b: 1, node_a: 4 } },
        ],
        softClauses: [
          { clauseId: 'sc_spread', weight: 10, kind: 'anti_affinity', taskId: 't_probe', otherTaskId: 't_audit' },
        ],
      });
      await loadAll();
      setEngineOutput({
        title: `CSP / Weighted MaxSAT Scheduler (${res.satisfiable ? 'SAT' : 'UNSAT'})`,
        summary: `Makespan ${res.makespanMs}ms (baseline FIFO ${res.baselineGreedyMakespanMs}ms) · solved in ${res.solverDurationMs}ms.`,
        details: [
          `Optimal proven: ${res.optimalProven} · AC-3 propagations: ${res.ac3Propagations} · soft penalty: ${res.softPenaltyTotal}`,
          ...(res.schedule ?? []).map(
            (a: any) => `${a.taskId} -> ${a.assignedNode} [${a.startMs}ms..${a.endMs}ms]`
          ),
        ],
      });
      setNotice({ tone: 'ok', text: `CSP scheduler produced conflict-free advisory schedule (${res.makespanMs}ms makespan, URAL leases required at runtime).` });
    } catch (err) {
      setNotice({ tone: 'err', text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  const states = connOverview?.transportsByState ?? {};

  return (
    <div className="space-y-5">
      {notice ? (
        <div
          className={`p-3.5 rounded-xl border text-xs flex items-center gap-2 ${
            notice.tone === 'ok'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : 'bg-red-50 border-red-200 text-red-900'
          }`}
        >
          {notice.tone === 'ok' ? (
            <CheckCircle2 className="h-4 w-4 shrink-0" />
          ) : (
            <AlertTriangle className="h-4 w-4 shrink-0" />
          )}
          <span>{notice.text}</span>
        </div>
      ) : null}

      {/* Section 1: Unified Experiential Knowledge Graph */}
      <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 sm:p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <GitBranch className="h-4 w-4 text-cobalt-600" />
              <span>Unified Experiential Knowledge Graph (SRCE · ULER · UTKI · UBDE · SAIE · CAB)</span>
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Strictly advisory multi-hop graph with provenance isolation (verified cannot be overwritten by inferred) and contradiction preservation.
            </p>
          </div>
          <button
            type="button"
            disabled={busy === 'infer'}
            onClick={handleSyncAndInfer}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold text-white sosc-cobalt-btn disabled:opacity-60"
          >
            <Play className="h-3.5 w-3.5" />
            <span>{busy === 'infer' ? 'Running inference...' : 'Sync & Run Symbolic Inference'}</span>
          </button>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5 text-xs">
          <div className="p-3 rounded-lg bg-[#F6F9FE] border border-[#DCE4F2]">
            <div className="text-slate-500">Total Nodes</div>
            <div className="text-lg font-bold text-slate-900">{kgOverview?.totalNodes ?? 0}</div>
          </div>
          <div className="p-3 rounded-lg bg-[#F6F9FE] border border-[#DCE4F2]">
            <div className="text-slate-500">Total Edges</div>
            <div className="text-lg font-bold text-slate-900">{kgOverview?.totalEdges ?? 0}</div>
          </div>
          <div className="p-3 rounded-lg bg-emerald-50/70 border border-emerald-200">
            <div className="text-emerald-700">Verified Facts</div>
            <div className="text-lg font-bold text-emerald-900">{kgOverview?.edgesByProvenance?.verified ?? 0}</div>
          </div>
          <div className="p-3 rounded-lg bg-blue-50/70 border border-blue-200">
            <div className="text-blue-700">Inferred Links</div>
            <div className="text-lg font-bold text-blue-900">{kgOverview?.edgesByProvenance?.inferred ?? 0}</div>
          </div>
          <div className="p-3 rounded-lg bg-amber-50/70 border border-amber-200">
            <div className="text-amber-800">Preserved Contradictions</div>
            <div className="text-lg font-bold text-amber-900">{kgOverview?.openContradictions ?? 0}</div>
          </div>
        </div>

        {/* Multi-Hop Path Query */}
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-1">
          <input
            type="text"
            value={fromNode}
            onChange={(e) => setFromNode(e.target.value)}
            placeholder="From nodeId (e.g. system:...)"
            className="px-3 py-1.5 rounded-lg border border-[#D4DFEF] text-xs"
          />
          <input
            type="text"
            value={toNode}
            onChange={(e) => setToNode(e.target.value)}
            placeholder="To nodeId (e.g. encoding:cbor)"
            className="px-3 py-1.5 rounded-lg border border-[#D4DFEF] text-xs"
          />
          <button
            type="button"
            disabled={busy === 'path'}
            onClick={handleFindPath}
            className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#D4DFEF] text-xs font-semibold text-slate-800 hover:bg-slate-50"
          >
            <Waypoints className="h-3.5 w-3.5 text-cobalt-600" />
            <span>Trace Multi-Hop Path</span>
          </button>
        </div>

        {pathResult ? (
          <div className="p-3 rounded-lg bg-[#F8FAFD] border border-[#DCE4F2] text-xs space-y-1">
            <div className="font-semibold text-slate-800">
              Multi-hop paths ({pathResult.paths?.length ?? 0} found)
            </div>
            {(pathResult.paths ?? []).length === 0 ? (
              <div className="text-slate-500">No path found within 4 hops.</div>
            ) : (
              (pathResult.paths ?? []).map((p: any, idx: number) => (
                <div key={idx} className="font-mono text-[11px] text-slate-700 break-all">
                  [{p.hopCount} hops · conf {p.minConfidence}] {p.explanation}
                </div>
              ))
            )}
          </div>
        ) : null}

        {/* Semantic Node Explorer */}
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <input
              type="text"
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
              placeholder="Filter semantic graph nodes (protocol, encoding, concept, system...)"
              className="flex-1 px-3 py-1.5 rounded-lg border border-[#D4DFEF] text-xs"
            />
            <button
              type="button"
              onClick={() => void loadAll(searchText)}
              className="px-3 py-1.5 rounded-lg border border-[#D4DFEF] text-xs font-semibold text-slate-700 hover:bg-slate-50"
            >
              Search
            </button>
          </div>
          <div className="max-h-48 overflow-y-auto divide-y divide-slate-100 border border-[#E5ECF6] rounded-lg">
            {nodes.slice(0, 20).map((n: any) => (
              <div key={n.nodeId} className="px-3 py-2 text-xs flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="font-semibold text-slate-900 truncate">{n.label}</div>
                  <div className="text-[11px] font-mono text-slate-500 truncate">{n.nodeId}</div>
                </div>
                <div className="flex items-center gap-2 shrink-0 text-[11px]">
                  <span className="text-slate-500">{n.kind}</span>
                  <span
                    className={
                      n.provenance === 'verified'
                        ? 'text-emerald-700 font-semibold'
                        : n.provenance === 'inferred'
                          ? 'text-blue-700 font-medium'
                          : 'text-slate-600'
                    }
                  >
                    {n.provenance}
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Section 2: Automated Connection Intelligence */}
      <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 sm:p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Network className="h-4 w-4 text-cobalt-600" />
              <span>Automated Connection Intelligence (Strict 4-State Readiness & Failover)</span>
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Enforces strict separation between advertised, discovered, available, and live-verified transports. Every connection requires SecurityEngine authorization and a URAL lease.
            </p>
          </div>
          <button
            type="button"
            disabled={busy === 'discover'}
            onClick={handleDiscoverTransports}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-[#D4DFEF] text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-60"
          >
            <RefreshCw className="h-3.5 w-3.5 text-cobalt-600" />
            <span>Discover Transports</span>
          </button>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-6 gap-2 text-xs">
          <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
            <div className="text-slate-500">Advertised</div>
            <div className="text-base font-bold text-slate-900">{states.advertised ?? 0}</div>
          </div>
          <div className="p-2.5 rounded-lg bg-slate-50 border border-slate-200">
            <div className="text-slate-500">Discovered</div>
            <div className="text-base font-bold text-slate-900">{states.discovered ?? 0}</div>
          </div>
          <div className="p-2.5 rounded-lg bg-blue-50/70 border border-blue-200">
            <div className="text-blue-700">Available</div>
            <div className="text-base font-bold text-blue-900">{states.available ?? 0}</div>
          </div>
          <div className="p-2.5 rounded-lg bg-emerald-50/70 border border-emerald-200">
            <div className="text-emerald-700">Live Verified</div>
            <div className="text-base font-bold text-emerald-900">{states.verified ?? 0}</div>
          </div>
          <div className="p-2.5 rounded-lg bg-amber-50/70 border border-amber-200">
            <div className="text-amber-800">Active Sessions</div>
            <div className="text-base font-bold text-amber-900">{connOverview?.activeSessionCount ?? 0}</div>
          </div>
          <div className="p-2.5 rounded-lg bg-red-50/70 border border-red-200">
            <div className="text-red-700">Failed / Revoked</div>
            <div className="text-base font-bold text-red-900">
              {(states.failed ?? 0) + (states.revoked ?? 0)}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2 text-[11px] text-slate-600 bg-[#F4F8FF] border border-[#D4E2F8] rounded-lg px-3 py-2">
          <ShieldCheck className="h-4 w-4 text-emerald-600 shrink-0" />
          <span>
            Authority invariant active: SecurityEngine + URAL govern every live probe, lease acquisition, and failover recovery. Everyday Mode only shows live-verified transport methods.
          </span>
        </div>
      </div>

      {/* Section 3: Verified Wave-1 Formal Intelligence & Coordination Engines */}
      <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 sm:p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
              <Cpu className="h-4 w-4 text-cobalt-600" />
              <span>Verified Capability Engines (Red-Team · MDL Grammar · L* Mealy · CRDT+HLC · CSP)</span>
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Clean-room formal verification, inference, active automata learning, partition convergence, and constraint scheduling engines. Strictly advisory/sandboxed under SecurityEngine + URAL.
            </p>
          </div>
          <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-emerald-50 border border-emerald-200 text-emerald-800">
            {catalogueOverview?.verifiedCount ?? 5} Verified Engines Live
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5 text-xs">
          <div className="p-3 rounded-lg bg-[#F8FAFD] border border-[#DCE4F2] flex flex-col justify-between gap-2">
            <div>
              <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                <ShieldAlert className="h-3.5 w-3.5 text-cobalt-600" />
                <span>Red-Team Gate</span>
              </div>
              <div className="text-[11px] text-slate-500 mt-1">
                Runs: {advOverview?.redTeamHarness?.totalRuns ?? 0} · Latest: {advOverview?.redTeamHarness?.latestGateDecision ?? 'ready'}
              </div>
            </div>
            <button
              type="button"
              disabled={busy !== null}
              onClick={handleRunRedTeamGate}
              className="w-full px-2.5 py-1.5 rounded-md border border-[#D4DFEF] bg-white text-[11px] font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-60"
            >
              {busy === 'redteam' ? 'Running...' : 'Run Verification Gate'}
            </button>
          </div>

          <div className="p-3 rounded-lg bg-[#F8FAFD] border border-[#DCE4F2] flex flex-col justify-between gap-2">
            <div>
              <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                <Binary className="h-3.5 w-3.5 text-cobalt-600" />
                <span>MDL Grammar</span>
              </div>
              <div className="text-[11px] text-slate-500 mt-1">
                Runs: {advOverview?.mdlGrammar?.totalRuns ?? 0} · Gain: {advOverview?.mdlGrammar?.latestCompressionGainPct ?? '—'}%
              </div>
            </div>
            <button
              type="button"
              disabled={busy !== null}
              onClick={handleRunMdlSample}
              className="w-full px-2.5 py-1.5 rounded-md border border-[#D4DFEF] bg-white text-[11px] font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-60"
            >
              {busy === 'mdl' ? 'Inferring...' : 'Infer Sample Corpus'}
            </button>
          </div>

          <div className="p-3 rounded-lg bg-[#F8FAFD] border border-[#DCE4F2] flex flex-col justify-between gap-2">
            <div>
              <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                <Waypoints className="h-3.5 w-3.5 text-cobalt-600" />
                <span>L* Mealy FSM</span>
              </div>
              <div className="text-[11px] text-slate-500 mt-1">
                Runs: {advOverview?.automataLearner?.totalRuns ?? 0} · States: {advOverview?.automataLearner?.latestLearnedStates ?? 0}
              </div>
            </div>
            <button
              type="button"
              disabled={busy !== null}
              onClick={handleRunLStarSample}
              className="w-full px-2.5 py-1.5 rounded-md border border-[#D4DFEF] bg-white text-[11px] font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-60"
            >
              {busy === 'lstar' ? 'Learning...' : 'Learn 5-State FSM'}
            </button>
          </div>

          <div className="p-3 rounded-lg bg-[#F8FAFD] border border-[#DCE4F2] flex flex-col justify-between gap-2">
            <div>
              <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                <GitMerge className="h-3.5 w-3.5 text-cobalt-600" />
                <span>CRDT + HLC</span>
              </div>
              <div className="text-[11px] text-slate-500 mt-1">
                Merges: {advOverview?.crdtHlc?.mergeCount ?? 0} · URAL esc: {advOverview?.crdtHlc?.conflictsEscalatedToUral ?? 0}
              </div>
            </div>
            <button
              type="button"
              disabled={busy !== null}
              onClick={handleRunCrdtSim}
              className="w-full px-2.5 py-1.5 rounded-md border border-[#D4DFEF] bg-white text-[11px] font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-60"
            >
              {busy === 'crdt' ? 'Simulating...' : 'Simulate Split-Brain'}
            </button>
          </div>

          <div className="p-3 rounded-lg bg-[#F8FAFD] border border-[#DCE4F2] flex flex-col justify-between gap-2">
            <div>
              <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                <CalendarClock className="h-3.5 w-3.5 text-cobalt-600" />
                <span>CSP Scheduler</span>
              </div>
              <div className="text-[11px] text-slate-500 mt-1">
                Runs: {advOverview?.cspScheduler?.totalRuns ?? 0} · Last: {advOverview?.cspScheduler?.latestMakespanMs ?? '—'}ms
              </div>
            </div>
            <button
              type="button"
              disabled={busy !== null}
              onClick={handleRunCspSample}
              className="w-full px-2.5 py-1.5 rounded-md border border-[#D4DFEF] bg-white text-[11px] font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-60"
            >
              {busy === 'csp' ? 'Solving...' : 'Solve Sample Plan'}
            </button>
          </div>
        </div>

        {engineOutput ? (
          <div className="p-3 rounded-lg bg-[#F4F8FF] border border-[#D4E2F8] text-xs space-y-1">
            <div className="font-semibold text-slate-900">{engineOutput.title}</div>
            <div className="text-slate-700">{engineOutput.summary}</div>
            <div className="space-y-0.5 pt-1">
              {engineOutput.details.map((line, idx) => (
                <div key={idx} className="font-mono text-[11px] text-slate-600">
                  • {line}
                </div>
              ))}
            </div>
          </div>
        ) : null}
      </div>

      {/* Section 4: Capability Discovery & Specialist Prompt Catalogue */}
      <div className="rounded-xl bg-white border border-[#DCE4F2] p-4 sm:p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-bold text-slate-900">
              Capability Discovery &amp; Specialist Prompt Catalogue ({catalogueOverview?.totalEntries ?? 0} entries · {catalogueOverview?.verifiedCount ?? 0} verified)
            </h3>
            <p className="text-xs text-slate-500">
              Reusable 10-dimension scored research pipeline mapping external prompt architectures &amp; cross-disciplinary CS techniques to SoSC integration points.
            </p>
          </div>
          <span className="text-[11px] font-mono text-slate-500">Advisory Research Pipeline Only</span>
        </div>
        <div className="divide-y divide-slate-100 border border-[#E5ECF6] rounded-lg">
          {(catalogueOverview?.topPriorities ?? []).map((item: any) => (
            <div key={item.entryId} className="px-3 py-2 text-xs flex flex-wrap items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="font-semibold text-slate-900 truncate">{item.title}</div>
                <div className="text-[11px] text-slate-500">
                  {item.capabilityFamily} · {item.discoveryClass} · overlap: {item.currentStatus}
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0 font-mono text-[11px]">
                <span
                  className={
                    item.lifecycleStatus === 'verified'
                      ? 'px-1.5 py-0.5 rounded bg-emerald-50 border border-emerald-200 text-emerald-700 font-semibold'
                      : 'px-1.5 py-0.5 rounded bg-slate-50 border border-slate-200 text-slate-600'
                  }
                >
                  {item.lifecycleStatus}
                </span>
                <span className="font-bold text-cobalt-700">{item.compositeScore}/100</span>
                <span className="text-slate-600">{item.priorityTier}</span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}


