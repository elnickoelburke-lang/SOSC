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
