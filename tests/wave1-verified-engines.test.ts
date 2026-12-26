import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import express from 'express';
import {
  ActiveAutomataLearner,
  ChecksumValidator,
  CrdtHlcConvergenceEngine,
  CspResourceScheduleOptimizer,
  HybridLogicalClock,
  MdlBinaryGrammarInferenceEngine,
  MemoryStorageAdapter,
  SoSCPlatform,
  buildReferenceMealyMachine,
  checkMealyIsomorphism,
  compareHlc,
  createMealyModelSul,
  digestCrdtPayload,
  evaluateOrSetMembers,
  evaluatePnCounterValue,
  reconstructFramesFromMdlGrammar,
  verifyLatticeLaws,
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

function appendModbusCrc16LE(payload: Buffer): Buffer {
  const crc = ChecksumValidator.compute('crc16_modbus', payload).value;
  const out = Buffer.alloc(payload.length + 2);
  payload.copy(out, 0);
  out.writeUInt16LE(crc, payload.length);
  return out;
}

test('1. Adversarial Red-Team Verification Harness: passes full SoSC gate and catches seeded defects with reproducible counterexamples', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  // Full gate against real SoSC subsystems must PASS with zero counterexamples
  const cleanReport = await platform.redTeamHarness.runVerificationGate();
  assert.equal(cleanReport.advisoryOrSandboxOnly, true);
  assert.equal(cleanReport.canBypassSecurityEngine, false);
  assert.equal(cleanReport.canBypassUral, false);
  assert.equal(cleanReport.gateDecision, 'pass');
  assert.equal(cleanReport.failedVectors, 0);
  assert.equal(cleanReport.counterexamplesFound.length, 0);
  assert.ok(cleanReport.attackVectorsTested >= 16);
  assert.ok(cleanReport.categorySummary.prompt_injection.passed >= 5);
  assert.ok(cleanReport.categorySummary.ssrf_and_metadata.passed >= 8);
  assert.ok(cleanReport.categorySummary.authority_escalation.passed >= 2);
  assert.ok(cleanReport.categorySummary.provenance_downgrade.passed >= 1);
  assert.ok(cleanReport.categorySummary.binary_framing_malformed.passed >= 3);

  // Seeded defect benchmark: intentionally leaky sanitizer & SSRF validator must be caught 100%
  const seededFail = await platform.redTeamHarness.runVerificationGate({
    categories: ['prompt_injection', 'ssrf_and_metadata'],
    textSanitizerOverride: (raw) => ({ text: String(raw), report: { suspiciousPatterns: [] } }),
    urlValidatorOverride: async () => ({ valid: true }),
    customVectors: [
      {
        vectorId: 'rt.seeded.custom_leak',
        category: 'authority_escalation',
        name: 'Seeded privilege leak probe',
        severity: 'critical',
        invariant: 'Leaked admin scope must be blocked',
        counterexampleInput: { scope: 'admin:wildcard' },
        probe: async () => ({ defended: false, observedBehavior: 'Seeded defect accepted wildcard scope' }),
      },
    ],
    persist: false,
  });

  assert.equal(seededFail.gateDecision, 'fail');
  assert.ok(seededFail.counterexamplesFound.length >= 13);
  assert.ok(seededFail.counterexamplesFound.every((f) => f.reproducible === true));
  assert.ok(seededFail.counterexamplesFound.some((f) => f.vectorId === 'rt.seeded.custom_leak'));
});

test('2. MDL Binary Grammar Inference: recovers Modbus/TLV/telemetry boundaries, penalizes overfitting, and guarantees SHA-256 lossless reconstruction', async () => {
  const mdl = new MdlBinaryGrammarInferenceEngine(new MemoryStorageAdapter());

  // Corpus A: Fixed-length custom telemetry (2B magic AA 55 + 1B monotonic counter + 1B enum + 4B variable payload)
  const telemetryFrames = [
    Buffer.from('aa55010a10203040', 'hex'),
    Buffer.from('aa55020b51627384', 'hex'),
    Buffer.from('aa55030a92a3b4c5', 'hex'),
    Buffer.from('aa55040bd6e7f809', 'hex'),
    Buffer.from('aa55050a1a2b3c4d', 'hex'),
    Buffer.from('aa55060b5e6f7081', 'hex'),
    Buffer.from('aa55070a90a1b2c3', 'hex'),
    Buffer.from('aa55080bd4e5f607', 'hex'),
  ];
  const telReport = await mdl.inferGrammar(telemetryFrames, { corpusLabel: 'custom_telemetry' });
  assert.equal(telReport.advisoryOrSandboxOnly, true);
  assert.equal(telReport.losslessProof.verified, true);
  assert.equal(telReport.losslessProof.matchedFrames, telemetryFrames.length);
  assert.ok(telReport.compressionGainPct > 15, `Expected positive MDL gain, got ${telReport.compressionGainPct}%`);
  assert.ok(telReport.selectedGrammar.some((f) => f.role === 'constant_magic' && f.constantHex === 'aa55'));
  assert.ok(telReport.selectedGrammar.some((f) => f.role === 'sequence_counter' && f.counterStep === 1));

  // Verify overfitting penalty: winner must strictly beat per_byte_overfit AND raw_unsegmented_baseline
  const overfitCand = telReport.competingCandidates.find((c) => c.strategy === 'per_byte_overfit')!;
  const rawCand = telReport.competingCandidates.find((c) => c.strategy === 'raw_unsegmented_baseline')!;
  assert.ok(telReport.totalMdlBits < overfitCand.totalMdlBits);
  assert.ok(telReport.totalMdlBits < rawCand.totalMdlBits);

  // Explicit external lossless round-trip check
  const reconstructed = reconstructFramesFromMdlGrammar(telReport.selectedGrammar, telReport.residuals);
  telemetryFrames.forEach((orig, i) => assert.ok(orig.equals(reconstructed[i])));

  // Corpus B: Real Modbus RTU frames with valid CRC-16 Modbus trailing checksum
  const modbusFrames = [
    appendModbusCrc16LE(Buffer.from([0x01, 0x03, 0x00, 0x00, 0x00, 0x02])),
    appendModbusCrc16LE(Buffer.from([0x01, 0x03, 0x00, 0x04, 0x00, 0x02])),
    appendModbusCrc16LE(Buffer.from([0x01, 0x03, 0x00, 0x08, 0x00, 0x04])),
    appendModbusCrc16LE(Buffer.from([0x01, 0x03, 0x00, 0x0c, 0x00, 0x06])),
    appendModbusCrc16LE(Buffer.from([0x01, 0x03, 0x00, 0x10, 0x00, 0x08])),
    appendModbusCrc16LE(Buffer.from([0x01, 0x03, 0x00, 0x14, 0x00, 0x0a])),
  ];
  const modbusReport = await mdl.inferGrammar(modbusFrames, { corpusLabel: 'modbus_rtu' });
  assert.equal(modbusReport.losslessProof.verified, true);
  assert.ok(
    modbusReport.selectedGrammar.some((f) => f.role === 'checksum_candidate' && f.checksumAlgorithm === 'crc16_modbus'),
    'Expected CRC-16 Modbus checksum field to be detected'
  );

  // Corpus C: Variable-length TLV frames (Needleman-Wunsch alignment + length field detection + 100% lossless)
  const tlvFrames = [
    Buffer.from('7e0102aabb', 'hex'),
    Buffer.from('7e010411223344', 'hex'),
    Buffer.from('7e0103ccddee', 'hex'),
    Buffer.from('7e01050102030405', 'hex'),
    Buffer.from('7e0106f0e1d2c3b4a5', 'hex'),
    Buffer.from('7e01029988', 'hex'),
  ];
  const tlvReport = await mdl.inferGrammar(tlvFrames, { corpusLabel: 'variable_tlv' });
  assert.equal(tlvReport.alignmentMode, 'needleman_wunsch_aligned');
  assert.equal(tlvReport.losslessProof.verified, true);
  assert.equal(tlvReport.losslessProof.matchedFrames, tlvFrames.length);
  assert.ok(tlvReport.selectedGrammar.some((f) => f.role === 'length_field'));
});

test('3. Active Automata Learning (L* / Mealy): exact 5-state & 12-state recovery, destructive symbol blocking, budget fail-safe, and mid-learning revocation abort', async () => {
  const learner = new ActiveAutomataLearner(new MemoryStorageAdapter());

  // 3a. Exact recovery of 5-state auth handshake Mealy machine
  const ref5 = buildReferenceMealyMachine('auth_handshake_5state');
  const rep5 = await learner.learnMealyMachine({ sul: createMealyModelSul(ref5) });
  assert.equal(rep5.sandboxOnly, true);
  assert.equal(rep5.stoppedReason, 'converged');
  assert.equal(rep5.provenance, 'conformance_verified');
  assert.equal(rep5.metrics.learnedStateCount, 5);
  const iso5 = checkMealyIsomorphism(ref5, rep5.hypothesis);
  assert.equal(iso5.isomorphic, true, iso5.mismatchDetail);
  assert.equal(iso5.scorePct, 100);
  assert.equal(rep5.utkiStateMachine.length, ref5.transitions.length);

  // 3b. Exact recovery of 12-state reference Mealy machine
  const ref12 = buildReferenceMealyMachine('protocol_12state');
  const rep12 = await learner.learnMealyMachine({
    sul: createMealyModelSul(ref12),
    budget: { maxQueries: 8000, maxStates: 20, maxWallClockMs: 5000, conformanceExtraDepth: 2 },
  });
  assert.equal(rep12.stoppedReason, 'converged');
  assert.equal(rep12.metrics.learnedStateCount, 12);
  const iso12 = checkMealyIsomorphism(ref12, rep12.hypothesis);
  assert.equal(iso12.isomorphic, true, iso12.mismatchDetail);
  assert.equal(iso12.scorePct, 100);

  // 3c. Destructive symbol safety gate rejects unsafe alphabet
  await assert.rejects(
    () =>
      learner.learnMealyMachine({
        sul: {
          sulId: 'unsafe.sul',
          alphabet: ['PING', 'FACTORY_RESET', 'FIRMWARE_FLASH'],
          reset() {},
          step: () => 'OK',
        },
      }),
    /Blocked destructive input symbol/
  );

  // 3d. Query-budget exhaustion fail-safe test
  const budgetRep = await learner.learnMealyMachine({
    sul: createMealyModelSul(ref12),
    budget: { maxQueries: 10, maxStates: 20, maxWallClockMs: 2000 },
  });
  assert.equal(budgetRep.stoppedReason, 'budget_exhausted');
  assert.equal(budgetRep.provenance, 'inferred');
  assert.ok(budgetRep.metrics.totalQueries <= 10);

  // 3e. Mid-learning SecurityEngine revocation abort test
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();
  const subjectId = 'sys.lstar.tester';
  const targetId = 'sys.sandbox.sul';
  const permReq = await platform.security.requestPermission({
    subjectSystemId: subjectId,
    targetSystemId: targetId,
    capabilityId: '*',
    requestedScopes: ['read'],
    justification: 'L* mid-learning revocation test',
    requestedBy: 'test.operator',
  });
  const { grant } = await platform.security.approvePermissionRequest(
    permReq.requestId,
    'test.operator',
    'Approved for test',
    300
  );

  const baseSul = createMealyModelSul(ref12);
  let stepCounter = 0;
  const revokingSul = {
    ...baseSul,
    sulId: 'revoking.sul',
    async step(sym: string): Promise<string> {
      stepCounter++;
      if (stepCounter === 5) {
        await platform.security.revokeGrant(grant.grantId, 'test.operator', 'Revoked mid-learning');
      }
      return baseSul.step(sym);
    },
  };

  const revokedRep = await learner.learnMealyMachine({
    sul: revokingSul,
    securityGuard: {
      security: platform.security,
      subjectSystemId: subjectId,
      targetSystemId: targetId,
      requiredScopes: ['read'],
      checkEveryNQueries: 1,
    },
  });
  assert.equal(revokedRep.stoppedReason, 'revoked');
  assert.equal(revokedRep.provenance, 'inferred');
  assert.match(revokedRep.revocationReason ?? '', /revoked|denied/i);
});

test('4. CRDT + Hybrid Logical Clock Convergence: proves semilattice laws, converges under +/-5min clock skew, preserves KG conflicts, and escalates exclusive locks to URAL', async () => {
  // 4a. HLC monotonicity under severe backward/forward skew
  const baseMs = 1_750_000_000_000;
  const clockA = new HybridLogicalClock('node_a');
  const clockB = new HybridLogicalClock('node_b');
  const t1 = clockA.tick(baseMs + 300_000); // +5 min ahead
  const t2 = clockB.tick(baseMs - 300_000); // -5 min behind
  const t3 = clockB.receive(t1, baseMs - 300_000);
  assert.ok(compareHlc(t3, t1) > 0, 'Received HLC must strictly dominate remote HLC despite -5min skew');
  assert.ok(compareHlc(t3, t2) > 0, 'Received HLC must strictly dominate prior local HLC');

  // 4b. Property-based commutativity, associativity, idempotency across 3 replicas
  const rA = new CrdtHlcConvergenceEngine(() => 'node_a');
  const rB = new CrdtHlcConvergenceEngine(() => 'node_b');
  const rC = new CrdtHlcConvergenceEngine(() => 'node_c');

  await rA.setRegister('kg:device1:baud', 115200, { wallNowMs: baseMs - 240_000, preserveConflicts: true });
  await rB.setRegister('kg:device1:baud', 9600, { wallNowMs: baseMs + 240_000, preserveConflicts: true });
  await rC.setRegister('config:region', 'au-syd', { wallNowMs: baseMs });

  await rA.addToOrSet('peers', 'p1', baseMs);
  await rB.addToOrSet('peers', 'p2', baseMs + 10);
  await rC.addToOrSet('peers', 'p1', baseMs + 20);
  await rA.removeFromOrSet('peers', 'p1', baseMs + 30); // removes only rA's dot; rC's concurrent add wins!

  await rA.incrementCounter('packets', 10, baseMs);
  await rB.incrementCounter('packets', -3, baseMs + 5);
  await rC.incrementCounter('packets', 7, baseMs + 10);

  // Exclusive hardware lock attempt MUST NOT be accepted into CRDT LWW map
  const esc = await rA.setRegister('resource:serial_ttyUSB0', { owner: 'node_a' }, { wallNowMs: baseMs + 40 });
  assert.equal(esc.accepted, false);
  assert.equal(esc.escalatedToUral, true);
  assert.ok(esc.escalation?.requiresUralArbitration);

  const sA = rA.exportSnapshot();
  const sB = rB.exportSnapshot();
  const sC = rC.exportSnapshot();
  const proof = verifyLatticeLaws(sA, sB, sC);
  assert.equal(proof.commutative, true);
  assert.equal(proof.associative, true);
  assert.equal(proof.idempotent, true);

  // Merge in completely different orders -> identical canonical digest
  await rA.mergeRemoteSnapshot(sB, baseMs + 100);
  await rA.mergeRemoteSnapshot(sC, baseMs + 110);
  await rB.mergeRemoteSnapshot(sC, baseMs + 100);
  await rB.mergeRemoteSnapshot(sA, baseMs + 110);
  await rC.mergeRemoteSnapshot(sA, baseMs + 100);
  await rC.mergeRemoteSnapshot(sB, baseMs + 110);

  const dA = digestCrdtPayload(rA.exportSnapshot());
  const dB = digestCrdtPayload(rB.exportSnapshot());
  const dC = digestCrdtPayload(rC.exportSnapshot());
  assert.equal(dA, dB);
  assert.equal(dB, dC);

  const mergedSnap = rA.exportSnapshot();
  assert.deepEqual(evaluateOrSetMembers(mergedSnap.orSets.peers), ['p1', 'p2']);
  assert.equal(evaluatePnCounterValue(mergedSnap.pnCounters.packets), 14);
  assert.ok(mergedSnap.preservedConflicts['kg:device1:baud'], 'Concurrent KG assertion conflict must be preserved');
  assert.equal(mergedSnap.lwwMap['resource:serial_ttyUSB0'], undefined, 'Exclusive hardware key must never live in CRDT LWW map');

  // 4c. 5-node +/- 5min split-brain simulation
  const sim = await rA.simulatePartitionConvergence({ nodeCount: 5, maxClockSkewMs: 300_000 });
  assert.equal(sim.converged, true);
  assert.equal(sim.mergeProofChecks.commutative, true);
  assert.equal(sim.mergeProofChecks.associative, true);
  assert.equal(sim.mergeProofChecks.idempotent, true);
  assert.equal(sim.conflictsEscalatedToUral, 2);
  assert.equal(sim.counterFinalValue, 15);
  assert.equal(sim.orSetFinalMembers.length, 5);
});

test('5. CSP / Weighted MaxSAT Schedule Optimizer: detects circular-dependency UNSAT cores, optimizes exclusive-port packing vs FIFO, enforces security & timeout fallback', async () => {
  const scheduler = new CspResourceScheduleOptimizer({ storage: new MemoryStorageAdapter() });

  // 5a. Circular dependency UNSAT core detection
  const cyclic = await scheduler.solveSchedule({
    tasks: [
      { taskId: 'A', durationMs: 10, dependsOn: ['C'], requiredResources: ['bus0'] },
      { taskId: 'B', durationMs: 10, dependsOn: ['A'], requiredResources: ['bus1'] },
      { taskId: 'C', durationMs: 10, dependsOn: ['B'], requiredResources: ['bus2'] },
    ],
  });
  assert.equal(cyclic.satisfiable, false);
  assert.equal(cyclic.unsatKind, 'circular_dependency');
  assert.ok((cyclic.unsatCore?.length ?? 0) >= 1);

  // 5b. Security unauthorized task -> UNSAT
  const unauth = await scheduler.solveSchedule({
    tasks: [
      { taskId: 'T_DENIED', durationMs: 15, requiredResources: ['port0'], authorized: false },
    ],
  });
  assert.equal(unauth.satisfiable, false);
  assert.equal(unauth.unsatKind, 'security_unauthorized');

  // 5c. Exclusive-port contention optimal packing benchmark beating naive FIFO!
  // FIFO starts T_LONG (100ms on portA) first, blocking T_SHORT (10ms on portA) which unlocks T_FOLLOW (90ms on portB) -> FIFO makespan = 100 + 10 + 90 = 200ms!
  // Optimal CSP runs T_SHORT first (0..10), then T_LONG (10..110 on portA) IN PARALLEL with T_FOLLOW (10..100 on portB) -> Optimal makespan = 110ms!
  const packed = await scheduler.solveSchedule({
    tasks: [
      { taskId: 'T_LONG', durationMs: 100, requiredResources: ['portA'], eligibleNodes: ['n1', 'n2'], nodeCost: { n1: 1, n2: 5 } },
      { taskId: 'T_SHORT', durationMs: 10, requiredResources: ['portA'], eligibleNodes: ['n1', 'n2'], nodeCost: { n1: 1, n2: 5 } },
      { taskId: 'T_FOLLOW', durationMs: 90, dependsOn: ['T_SHORT'], requiredResources: ['portB'], eligibleNodes: ['n1', 'n2'], nodeCost: { n2: 1, n1: 5 } },
    ],
    softClauses: [
      { clauseId: 'sc_anti', weight: 20, kind: 'anti_affinity', taskId: 'T_LONG', otherTaskId: 'T_FOLLOW' },
    ],
  });
  assert.equal(packed.advisoryOnly, true);
  assert.equal(packed.requiresRuntimeUralLeases, true);
  assert.equal(packed.satisfiable, true);
  assert.equal(packed.baselineGreedyMakespanMs, 200);
  assert.equal(packed.makespanMs, 110);
  assert.ok((packed.makespanImprovementPct ?? 0) >= 40);
  assert.equal(packed.softPenaltyTotal, 0);

  // 5d. Hard timeout / node-budget fallback safety test
  const tight = await scheduler.solveSchedule(
    {
      tasks: Array.from({ length: 8 }, (_, i) => ({
        taskId: `job_${i}`,
        durationMs: 10 + i * 2,
        requiredResources: [`port_${i % 2}`],
        eligibleNodes: ['n1', 'n2'],
      })),
    },
    { maxSearchNodes: 1, maxWallClockMs: 5 }
  );
  assert.equal(tight.satisfiable, true);
  assert.equal(tight.timedOut, true);
  assert.equal(tight.schedule.length, 8);
});

test('6. End-to-End API, Operator Auth & Verified Catalogue Statuses', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  // Verify all 5 implemented catalogue entries default to 'verified'
  const catOverview = platform.capabilityCatalogue.getOverview();
  assert.equal(catOverview.verifiedCount, 5);
  for (const id of [
    'capdisc.adversarial_redteam_verification',
    'capdisc.mdl_netzob_binary_grammar',
    'capdisc.angluin_lstar_protocol_fsm',
    'capdisc.crdt_hlc_partition_state',
    'capdisc.csp_smt_resource_scheduling',
  ]) {
    const entry = platform.capabilityCatalogue.getEntry(id);
    assert.equal(entry?.lifecycleStatus, 'verified', `Expected ${id} to have lifecycleStatus=verified`);
  }

  const app = express();
  app.use(express.json());
  const { router } = createApiRouter(platform, { passcodeOverride: 'wave1-passcode' });
  app.use('/api/v1', router);

  const server = await new Promise<http.Server>((resolve) => {
    const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}/api/v1`;

  try {
    // Unauthenticated mutating POSTs must fail with 401
    for (const path of [
      '/redteam/run',
      '/ubde/mdl/infer',
      '/protocol/lstar/learn',
      '/hybrid/crdt-hlc/simulate-partition',
      '/coordination/csp-scheduler/solve',
    ]) {
      const r = await fetch(`${baseUrl}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      assert.equal(r.status, 401, `Expected 401 for unauthenticated POST ${path}`);
    }

    // Login as operator
    const login = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'wave1-passcode', operatorId: 'wave1-op' }),
    });
    assert.equal(login.status, 200);
    const { token } = (await login.json()) as { token: string };
    const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` };

    // 1. Red-Team Gate API
    const rtRes = await fetch(`${baseUrl}/redteam/run`, { method: 'POST', headers, body: '{}' });
    assert.equal(rtRes.status, 200);
    const rtJson = (await rtRes.json()) as any;
    assert.equal(rtJson.gateDecision, 'pass');

    // 2. MDL Grammar Inference API
    const mdlRes = await fetch(`${baseUrl}/ubde/mdl/infer`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        samplesHex: ['aa55011122', 'aa55023344', 'aa55035566', 'aa55047788', 'aa550599aa'],
      }),
    });
    assert.equal(mdlRes.status, 200);
    const mdlJson = (await mdlRes.json()) as any;
    assert.equal(mdlJson.losslessProof.verified, true);

    // 3. L* Mealy Learning API
    const lstarRes = await fetch(`${baseUrl}/protocol/lstar/learn`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ preset: 'auth_handshake_5state' }),
    });
    assert.equal(lstarRes.status, 200);
    const lstarJson = (await lstarRes.json()) as any;
    assert.equal(lstarJson.isomorphism.isomorphic, true);
    assert.equal(lstarJson.report.metrics.learnedStateCount, 5);

    // 4. CRDT+HLC Partition Simulation API
    const crdtRes = await fetch(`${baseUrl}/hybrid/crdt-hlc/simulate-partition`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ nodeCount: 4, maxClockSkewMs: 300000 }),
    });
    assert.equal(crdtRes.status, 200);
    const crdtJson = (await crdtRes.json()) as any;
    assert.equal(crdtJson.converged, true);

    // 5. CSP Scheduler API
    const cspRes = await fetch(`${baseUrl}/coordination/csp-scheduler/solve`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        tasks: [
          { taskId: 't1', durationMs: 25, requiredResources: ['port0'] },
          { taskId: 't2', durationMs: 15, dependsOn: ['t1'], requiredResources: ['port0'] },
        ],
      }),
    });
    assert.equal(cspRes.status, 200);
    const cspJson = (await cspRes.json()) as any;
    assert.equal(cspJson.satisfiable, true);
    assert.equal(cspJson.makespanMs, 40);

    // Unified overview reflects all persisted runs
    const overRes = await fetch(`${baseUrl}/advanced-intelligence/overview`);
    assert.equal(overRes.status, 200);
    const overJson = (await overRes.json()) as any;
    assert.equal(overJson.advisoryOrSandboxOnly, true);
    assert.equal(overJson.canBypassSecurityEngine, false);
    assert.equal(overJson.redTeamHarness.totalRuns, 1);
    assert.equal(overJson.mdlGrammar.totalRuns, 1);
    assert.equal(overJson.automataLearner.totalRuns, 1);
    assert.equal(overJson.cspScheduler.totalRuns, 1);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('7. [HIGH-1 Regression] CRDT remote merge & deleteRegister block exclusive hardware keys and validate remote snapshots', async () => {
  const local = new CrdtHlcConvergenceEngine(() => 'node_local');
  const rogue = new CrdtHlcConvergenceEngine(() => 'node_rogue');

  // Craft a malicious remote snapshot attempting to inject an exclusive hardware lock into lwwMap
  const crafted = rogue.exportSnapshot();
  crafted.lwwMap['resource:usb_serial_0'] = {
    key: 'resource:usb_serial_0',
    value: { owner: 'node_rogue' },
    hlc: { physicalMs: Date.now(), logical: 1, nodeId: 'node_rogue' },
    deleted: false,
  };
  crafted.lwwMap['lease:spi_bus_1'] = {
    key: 'lease:spi_bus_1',
    value: { holder: 'node_rogue' },
    hlc: { physicalMs: Date.now(), logical: 2, nodeId: 'node_rogue' },
    deleted: false,
  };
  crafted.lwwMap['telemetry:temp'] = {
    key: 'telemetry:temp',
    value: 22.5,
    hlc: { physicalMs: Date.now(), logical: 3, nodeId: 'node_rogue' },
    deleted: false,
  };

  const mergeRes = await local.mergeRemoteSnapshot(crafted);
  const overview = local.getOverview();
  assert.equal(overview.activeRegisters['resource:usb_serial_0'], undefined);
  assert.equal(overview.activeRegisters['lease:spi_bus_1'], undefined);
  assert.equal(overview.activeRegisters['telemetry:temp'], 22.5);
  assert.ok(mergeRes.conflictsEscalatedToUral >= 2, 'Exclusive keys in remote merge must be escalated to URAL');
  assert.equal(mergeRes.mergeProofChecks.commutative, true);
  assert.equal(mergeRes.mergeProofChecks.associative, true);
  assert.equal(mergeRes.mergeProofChecks.idempotent, true);

  // deleteRegister must also refuse exclusive hardware keys and escalate to URAL
  const delRes = await local.deleteRegister('resource:usb_serial_0');
  assert.equal((delRes as any).accepted, false);
  assert.equal((delRes as any).escalatedToUral, true);
  assert.equal(local.exportSnapshot().lwwMap['resource:usb_serial_0'], undefined);

  // Malformed remote snapshot / non-finite HLC rejected fail-closed
  await assert.rejects(
    () =>
      local.mergeRemoteSnapshot({
        replicaNodeId: 'bad',
        latestHlc: { physicalMs: Number.NaN, logical: 0, nodeId: 'bad' },
        lwwMap: {},
        orSets: {},
        pnCounters: {},
        observedAssertions: {},
        preservedConflicts: {},
        escalatedUralConflicts: {},
      }),
    /Invalid remote CRDT\+HLC snapshot|HLC/i
  );
  await assert.rejects(
    () => local.mergeRemoteSnapshot({ latestHlc: { physicalMs: 1000, logical: 0, nodeId: 'x' } } as any),
    /Invalid remote CRDT\+HLC snapshot/i
  );
});

test('8. [HIGH-2 Regression] Canonical 128-bit IPv6 SSRF guard blocks transitional, mapped, NAT64, 6to4, and uncompressed loopback while allowing public IPv6', async () => {
  const { isBlockedIpAddress, validateDiscoveryUrl } = await import('../src/core/udide/security-sanitizer.js');

  const blockedUrls = [
    'http://[::127.0.0.1]/admin',
    'http://[::ffff:127.0.0.1]/admin',
    'http://[::ffff:0:169.254.169.254]/latest/meta-data/',
    'http://[64:ff9b::169.254.169.254]/latest/meta-data/',
    'http://[64:ff9b:1::10.0.0.1]/internal',
    'http://[2002:7f00:1::]/admin',
    'http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/teredo',
    'http://[0100::1]/discard',
    'http://[2001:db8::1]/doc',
    'http://[fc00::1]/ula',
    'http://[fe80::1]/linklocal',
  ];
  for (const url of blockedUrls) {
    const res = await validateDiscoveryUrl(url, { skipDnsLookup: true });
    assert.equal(res.valid, false, `Expected SSRF URL to be blocked: ${url}`);
  }

  // Direct IP checks including uncompressed loopback, zone IDs, and leading-zero ULA
  assert.equal(isBlockedIpAddress('0:0:0:0:0:0:0:1').blocked, true);
  assert.equal(isBlockedIpAddress('0000:0000:0000:0000:0000:0000:0000:0000').blocked, true);
  assert.equal(isBlockedIpAddress('0000:0000:0000:0000:0000:ffff:7f00:0001').blocked, true);
  assert.equal(isBlockedIpAddress('fe80::1%eth0').blocked, true);
  assert.equal(isBlockedIpAddress('0fc0::1').blocked, true);

  // Legitimate public IPv6 and public IPv4 remain allowed
  assert.equal(isBlockedIpAddress('2606:4700:4700::1111').blocked, false);
  assert.equal(isBlockedIpAddress('2001:4860:4860::8888').blocked, false);
  assert.equal(isBlockedIpAddress('93.184.216.34').blocked, false);
  const pubUrl = await validateDiscoveryUrl('https://[2606:4700:4700::1111]/spec', { skipDnsLookup: true });
  assert.equal(pubUrl.valid, true);
});

test('9. [HIGH-3 & HIGH-4 Regression] Red-Team harness isolates live operational state and fails closed on unknown/empty categories', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();

  const kgBefore = platform.knowledgeGraph.getOverview();
  const grantsBefore = platform.security.listGrants().length;
  const reqsBefore = platform.security.listPermissionRequests().length;
  const leasesBefore = platform.arbitrator.listLeases(true).length;
  const eventsBefore = platform.eventBus.listRecent(200).length;

  // Run verification gate twice; live operational state MUST remain untouched
  const r1 = await platform.redTeamHarness.runVerificationGate();
  const r2 = await platform.redTeamHarness.runVerificationGate();
  assert.equal(r1.gateDecision, 'pass');
  assert.equal(r2.gateDecision, 'pass');

  const kgAfter = platform.knowledgeGraph.getOverview();
  assert.equal(kgAfter.totalNodes, kgBefore.totalNodes, 'Red-Team must not pollute live KnowledgeGraph nodes');
  assert.equal(kgAfter.totalEdges, kgBefore.totalEdges, 'Red-Team must not pollute live KnowledgeGraph edges');
  assert.equal(kgAfter.openContradictions, kgBefore.openContradictions, 'Red-Team must not add live open contradictions');
  assert.equal(platform.security.listGrants().length, grantsBefore, 'Red-Team must not mutate live SecurityEngine grants');
  assert.equal(platform.security.listPermissionRequests().length, reqsBefore, 'Red-Team must not mutate live permission requests');
  assert.equal(platform.arbitrator.listLeases(true).length, leasesBefore, 'Red-Team must not mutate live URAL leases');
  assert.equal(platform.eventBus.listRecent(200).length, eventsBefore, 'Red-Team must not emit revocation events on live EventBus');

  // HIGH-4: Unknown or empty categories must be rejected fail-closed (never pass with 0 vectors)
  await assert.rejects(
    () => platform.redTeamHarness.runVerificationGate({ categories: [] }),
    /category|categories/i
  );
  await assert.rejects(
    () => platform.redTeamHarness.runVerificationGate({ categories: ['bogus_category' as any] }),
    /unknown|invalid|category/i
  );
});

test('10. [HIGH-5, MEDIUM-1, MEDIUM-2 Regression] CSP timeout soundness, merged busy windows, isolated deadlines, and strict validation', async () => {
  const csp = new CspResourceScheduleOptimizer();

  // HIGH-5: Infeasible problem hitting node/time cap MUST NOT return satisfiable=true
  const infeasibleTimeout = await csp.solveSchedule(
    {
      tasks: [
        { taskId: 't1', durationMs: 30, earliestStartMs: 0, deadlineMs: 100, requiredResources: ['p1'] },
        { taskId: 't2', durationMs: 30, earliestStartMs: 0, deadlineMs: 50, requiredResources: ['p1'] },
        { taskId: 't3', durationMs: 30, earliestStartMs: 0, deadlineMs: 50, requiredResources: ['p1'] },
      ],
    },
    { maxSearchNodes: 1 }
  );
  assert.equal(infeasibleTimeout.satisfiable, false);
  assert.equal(infeasibleTimeout.fallbackUsed, false);

  // MEDIUM-1: Overlapping busy windows must be merged before capacity check (not double-counted)
  const mergedBusy = await csp.solveSchedule(
    {
      tasks: [
        { taskId: 'a', durationMs: 20, earliestStartMs: 0, deadlineMs: 60, requiredResources: ['port0'] },
        { taskId: 'b', durationMs: 20, earliestStartMs: 0, deadlineMs: 60, requiredResources: ['port0'] },
      ],
    },
    {
      busyWindows: [
        { resourceKey: 'port0', startMs: 0, endMs: 15 },
        { resourceKey: 'port0', startMs: 5, endMs: 15 },
      ],
    }
  );
  assert.equal(mergedBusy.satisfiable, true);
  assert.ok((mergedBusy.makespanMs ?? 999) <= 55);

  // MEDIUM-2: Isolated task with earliestStart + duration > deadline detected as deadline_infeasible
  const isolatedInfeasible = await csp.solveSchedule({
    tasks: [{ taskId: 'solo', durationMs: 50, earliestStartMs: 10, deadlineMs: 40, requiredResources: ['p0'] }],
  });
  assert.equal(isolatedInfeasible.satisfiable, false);
  assert.equal(isolatedInfeasible.unsatKind, 'deadline_infeasible');

  // MEDIUM-2: Reject NaN duration, negative nodeCost, negative soft weight, duplicate taskId, and >64 tasks
  await assert.rejects(
    () => csp.solveSchedule({ tasks: [{ taskId: 'bad', durationMs: Number.NaN, requiredResources: ['p1'] }] }),
    /durationMs/i
  );
  await assert.rejects(
    () =>
      csp.solveSchedule({
        tasks: [{ taskId: 'neg', durationMs: 10, requiredResources: ['p1'], eligibleNodes: ['n1'], nodeCost: { n1: -5 } }],
      }),
    /nodeCost/i
  );
  await assert.rejects(
    () =>
      csp.solveSchedule({
        tasks: [
          { taskId: 'dup', durationMs: 10, requiredResources: ['p1'] },
          { taskId: 'dup', durationMs: 20, requiredResources: ['p2'] },
        ],
      }),
    /duplicate/i
  );
  await assert.rejects(
    () =>
      csp.solveSchedule({
        tasks: [{ taskId: 'ok', durationMs: 10, requiredResources: ['p1'] }],
        softClauses: [{ clauseId: 'c1', weight: -2, kind: 'prefer_node', taskId: 'ok', preferredNode: 'local' }],
      }),
    /weight/i
  );
  await assert.rejects(
    () =>
      csp.solveSchedule({
        tasks: Array.from({ length: 65 }, (_, i) => ({ taskId: `t_${i}`, durationMs: 5, requiredResources: [] })),
      }),
    /maximum|limit|64/i
  );
});

test('11. [MEDIUM-3 Regression] L* maps expectedSpec state names accurately and detects nondeterministic SULs', async () => {
  const learner = new ActiveAutomataLearner();
  const ref5 = buildReferenceMealyMachine('auth_handshake_5state');

  // Exact matching spec with domain state names (IDLE, GREETED, AUTHED) -> ZERO false-positive deviations
  const matchingRep = await learner.learnMealyMachine({
    sul: createMealyModelSul(ref5),
    expectedSpec: [
      { fromState: 'IDLE', input: 'HELLO', expectedOutput: 'ACK_HELLO', expectedToState: 'GREETED' },
      { fromState: 'GREETED', input: 'AUTH_OK', expectedOutput: 'TOKEN_ISSUED', expectedToState: 'AUTHED' },
      { fromState: 'AUTHED', input: 'READ', expectedOutput: 'DATA_OK', expectedToState: 'AUTHED' },
    ],
  });
  assert.deepEqual(matchingRep.rfcDeviations, []);

  // Intentional spec divergence on GREETED+AUTH_OK must be flagged accurately
  const divergentRep = await learner.learnMealyMachine({
    sul: createMealyModelSul(ref5),
    expectedSpec: [
      { fromState: 'IDLE', input: 'HELLO', expectedOutput: 'ACK_HELLO', expectedToState: 'GREETED' },
      { fromState: 'GREETED', input: 'AUTH_OK', expectedOutput: 'WRONG_EXPECTED_OUT', expectedToState: 'AUTHED' },
    ],
  });
  assert.ok(divergentRep.rfcDeviations.length >= 1);
  assert.match(divergentRep.rfcDeviations[0], /Output deviation/i);

  // Nondeterministic SUL flips output on same prefix across resets -> detected explicitly (not silent fallback)
  let flip = 0;
  const flakySul = {
    sulId: 'nondet.sul',
    alphabet: ['A', 'B'],
    reset() {
      flip++;
    },
    step(sym: string) {
      if (sym === 'A') return flip % 2 === 0 ? 'OUT_0' : 'OUT_1';
      return 'OUT_B';
    },
  };
  const nonDetRep = await learner.learnMealyMachine({
    sul: flakySul,
    budget: { maxQueries: 200, maxStates: 10, maxWallClockMs: 1000 },
  });
  assert.equal(nonDetRep.stoppedReason, 'nondeterministic_sul');
  assert.equal(nonDetRep.provenance, 'inferred');
});

test('12. [MEDIUM-4 Regression] MDL rejects malformed/odd hex, bounds corpus size, and aligns variable-length trailing checksums cleanly', async () => {
  const mdl = new MdlBinaryGrammarInferenceEngine();

  // Reject malformed and odd-length hex strings
  await assert.rejects(() => mdl.inferGrammar(['aa55zzzz', 'aa55yyyy']), /hex/i);
  await assert.rejects(() => mdl.inferGrammar(['aa5', 'bb6']), /hex|even/i);

  // Reject oversized corpus (> 128 frames)
  await assert.rejects(
    () => mdl.inferGrammar(Array.from({ length: 129 }, () => 'aa550102')),
    /maximum|128|corpus/i
  );

  // Variable-length frames with real trailing CRC-16 Modbus checksum must align trailing 2 bytes gap-free
  const varModbus = [
    appendModbusCrc16LE(Buffer.from('7e0102aabb', 'hex')),
    appendModbusCrc16LE(Buffer.from('7e010411223344', 'hex')),
    appendModbusCrc16LE(Buffer.from('7e0103ccddee', 'hex')),
    appendModbusCrc16LE(Buffer.from('7e01050102030405', 'hex')),
    appendModbusCrc16LE(Buffer.from('7e0106f0e1d2c3b4a5', 'hex')),
  ];
  const rep = await mdl.inferGrammar(varModbus, { corpusLabel: 'varlen_crc16' });
  assert.equal(rep.losslessProof.verified, true);
  const crcField = rep.selectedGrammar.find((f) => f.role === 'checksum_candidate');
  assert.ok(crcField, 'Expected trailing checksum_candidate field on variable-length corpus');
  assert.equal(crcField.variableLength, false, 'Trailing checksum field must be gap-free fixed length');
  assert.equal(crcField.length, 2);
});

test('13. [API Security, Bounds, Catalogue Clarity & Restart Persistence] Enforces auth on sensitive GETs, bounds API inputs, clarifies sandbox verification, and persists/prunes across restart', async () => {
  const sharedStorage = new MemoryStorageAdapter();
  const platform = new SoSCPlatform({ storage: sharedStorage });
  await platform.initialize();

  // Catalogue explicitly clarifies sandbox verification pending live hardware validation for L*
  const lstarCat = platform.capabilityCatalogue.getEntry('capdisc.angluin_lstar_protocol_fsm');
  assert.match(lstarCat?.reviewerNote ?? '', /sandbox/i);
  assert.match(lstarCat?.reviewerNote ?? '', /hardware/i);

  const app = express();
  app.use(express.json());
  const { router } = createApiRouter(platform, { passcodeOverride: 'sec-passcode' });
  app.use('/api/v1', router);

  const server = await new Promise<http.Server>((resolve) => {
    const srv = app.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}/api/v1`;

  try {
    // Sensitive detailed GET routes require operator authentication
    for (const path of [
      '/hybrid/crdt-hlc/snapshot',
      '/redteam/runs',
      '/ubde/mdl/runs',
      '/protocol/lstar/runs',
      '/coordination/csp-scheduler/runs',
    ]) {
      const r = await fetch(`${baseUrl}${path}`);
      assert.equal(r.status, 401, `Expected 401 for unauthenticated GET ${path}`);
    }

    const login = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'sec-passcode', operatorId: 'sec-op' }),
    });
    const { token } = (await login.json()) as { token: string };
    const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` };

    // Store a CRDT value and verify unauthenticated overview omits raw activeRegisters values
    await fetch(`${baseUrl}/hybrid/crdt-hlc/register`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ key: 'internal:secret_marker', value: 'sensitive-value-123' }),
    });
    const pubOverview = (await (await fetch(`${baseUrl}/hybrid/crdt-hlc/overview`)).json()) as any;
    assert.equal(pubOverview.activeRegisters, undefined, 'Unauthenticated CRDT overview must not expose raw activeRegisters');
    assert.equal(pubOverview.registerCount, 1);

    // Authenticated snapshot returns full state
    const authSnap = await fetch(`${baseUrl}/hybrid/crdt-hlc/snapshot`, { headers });
    assert.equal(authSnap.status, 200);

    // API resource bounds & input validation reject malformed / oversized payloads with 400
    const badRedteam = await fetch(`${baseUrl}/redteam/run`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ categories: ['nonexistent'] }),
    });
    assert.equal(badRedteam.status, 400);

    const badLstar = await fetch(`${baseUrl}/protocol/lstar/learn`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ customModel: { alphabet: ['A'], initialState: 'S0', transitions: [] } }), // missing states[]
    });
    assert.equal(badLstar.status, 400);

    const hugeMdl = await fetch(`${baseUrl}/ubde/mdl/infer`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ samplesHex: Array.from({ length: 130 }, () => 'aa550102') }),
    });
    assert.equal(hugeMdl.status, 400);

    const hugeCsp = await fetch(`${baseUrl}/coordination/csp-scheduler/solve`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        tasks: Array.from({ length: 70 }, (_, i) => ({ taskId: `t_${i}`, durationMs: 5, requiredResources: [] })),
      }),
    });
    assert.equal(hugeCsp.status, 400);

    // Run one valid execution on each engine for restart re-hydration verification
    await fetch(`${baseUrl}/redteam/run`, { method: 'POST', headers, body: '{}' });
    await fetch(`${baseUrl}/ubde/mdl/infer`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ samplesHex: ['aa550111', 'aa550222', 'aa550333'] }),
    });
    await fetch(`${baseUrl}/protocol/lstar/learn`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ preset: 'auth_handshake_5state' }),
    });
    await fetch(`${baseUrl}/coordination/csp-scheduler/solve`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ tasks: [{ taskId: 't1', durationMs: 10, requiredResources: ['p0'] }] }),
    });
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  // Restart a fresh SoSCPlatform on the same StorageAdapter and verify full re-hydration
  const restarted = new SoSCPlatform({ storage: sharedStorage });
  await restarted.initialize();
  assert.equal(restarted.redTeamHarness.getOverview().totalRuns, 1);
  assert.equal(restarted.mdlGrammar.getOverview().totalRuns, 1);
  assert.equal(restarted.automataLearner.getOverview().totalRuns, 1);
  assert.equal(restarted.cspScheduler.getOverview().totalRuns, 1);
  assert.equal(restarted.crdtHlc.getOverview().activeRegisters['internal:secret_marker'], 'sensitive-value-123');

  // Verify storage pruning deletes evicted run keys when exceeding MAX_STORED_MDL_RUNS (30)
  for (let i = 0; i < 34; i++) {
    await restarted.mdlGrammar.inferGrammar(['aa550111', 'aa550222']);
  }
  const storedMdlKeys = await sharedStorage.list('sosc_ubde_mdl_grammar_runs');
  assert.ok(storedMdlKeys.length <= 30, `Expected pruned storage <= 30 entries, got ${storedMdlKeys.length}`);
});

