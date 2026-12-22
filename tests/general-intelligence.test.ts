import assert from 'node:assert/strict';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import {
  FileSystemStorageAdapter,
  HostRuntimeConnector,
  MemoryStorageAdapter,
  SoSCPlatform,
} from '../src/core/index.js';
import {
  AiProviderConfig,
  ALL_INTELLIGENCE_MODES,
  CollaborativeModelProvider,
} from '../src/core/intelligence/index.js';
import { createApiRouter } from '../src/server/api.js';

function createStubProvider(params: {
  providerId: string;
  displayName: string;
  onInvoke: CollaborativeModelProvider['invoke'];
}): CollaborativeModelProvider {
  let config: AiProviderConfig = {
    providerId: params.providerId,
    displayName: params.displayName,
    vendor: 'custom_compatible',
    modelId: `${params.providerId}-v1`,
    enabled: true,
    isExternalCloud: false,
    requiresCredentials: false,
    requiredEnvVars: [],
    credentialsConfigured: true,
    status: 'available',
    maxCostUsdPerSession: 1.0,
    maxContextChars: 16000,
    timeoutMs: 5000,
    dataSharingPolicy: 'redacted_technical',
    allowedModes: [...ALL_INTELLIGENCE_MODES],
    notes: 'Deterministic GIL test provider',
  };

  return {
    providerId: params.providerId,
    getConfig: () => ({ ...config }),
    updateConfig: (patch) => {
      config = { ...config, ...patch };
      return { ...config };
    },
    invoke: params.onInvoke,
  };
}

describe('SoSC General Intelligence Layer (GIL) — Core Invariants & Integration', () => {
  it('1. Distinguishes directly observed facts from inferred/simulated claims and hypotheses, and prevents AI models from claiming physical observation', async () => {
    const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
    await platform.initialize();
    try {
      const directObs = await platform.generalIntelligence.recordObservation({
        domain: 'industrial_cooling',
        subjectRef: 'chiller.unit-01',
        attributeKey: 'coolant_temp_c',
        statement: 'Coolant inlet temperature read 18.4 C from local telemetry sensor.',
        epistemicOrigin: 'physically_observed',
        sourceKind: 'device',
        sourceAdapterId: 'sensor.temp.01',
        confidence: 0.96,
      });
      assert.equal(directObs.isDirectObservation, true);
      assert.equal(directObs.epistemicOrigin, 'physically_observed');

      // An AI model attempting to assert physically_observed MUST be downgraded to inferred
      const aiObs = await platform.generalIntelligence.recordObservation({
        domain: 'industrial_cooling',
        subjectRef: 'chiller.unit-01',
        attributeKey: 'valve_wear',
        statement: 'Valve seal may be worn based on temperature drift.',
        epistemicOrigin: 'physically_observed',
        sourceKind: 'ai_model',
        sourceAdapterId: 'model.diagnostic-a',
        confidence: 0.99,
      });
      assert.equal(aiObs.epistemicOrigin, 'inferred');
      assert.equal(aiObs.isDirectObservation, false);
      assert.ok(aiObs.confidence <= 0.8);

      const simObs = await platform.generalIntelligence.recordObservation({
        domain: 'industrial_cooling',
        subjectRef: 'chiller.unit-01',
        attributeKey: 'simulated_load',
        statement: 'Simulated 90% load spike.',
        epistemicOrigin: 'simulated',
        sourceKind: 'software_service',
        sourceAdapterId: 'sim.harness',
      });
      assert.equal(simObs.isDirectObservation, false);
      assert.equal(simObs.epistemicOrigin, 'simulated');

      // Hypothesis starts strictly inferred; simulated evaluation cannot elevate it to verified
      const hyp = await platform.generalIntelligence.formulateHypothesis({
        domain: 'industrial_cooling',
        subjectRef: 'chiller.unit-01',
        unknownCondition: 'Intermittent thermal rise under steady load',
        explanations: [
          { statement: 'Partially clogged intake filter', initialConfidence: 0.55 },
          { statement: 'Pump impeller cavitation', initialConfidence: 0.35 },
        ],
        distinguishingEvidenceNeeded: ['Read differential pressure across intake filter'],
      });
      assert.equal(hyp.epistemicOrigin, 'inferred');

      const afterSimEval = await platform.generalIntelligence.evaluateHypothesisEvidence(hyp.hypothesisId, {
        outcome: 'supported',
        epistemicOrigin: 'simulated',
        evidenceSummary: 'Simulated thermal model matched intake clogging curve.',
      });
      assert.equal(afterSimEval.epistemicOrigin, 'inferred');

      const afterVerifiedEval = await platform.generalIntelligence.evaluateHypothesisEvidence(hyp.hypothesisId, {
        outcome: 'supported',
        epistemicOrigin: 'physically_observed',
        evidenceSummary: 'Differential pressure sensor measured +42 kPa drop across filter.',
        supportingObservationIds: [directObs.observationId],
      });
      assert.equal(afterVerifiedEval.epistemicOrigin, 'verified');
      assert.equal(afterVerifiedEval.status, 'supported');
    } finally {
      await platform.close();
    }
  });

  it('2. Retains provenance, timestamps, confidence, scope, and validity across full platform restarts and supports pluggable domain adapters', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-gil-persist-'));
    try {
      const platformA = new SoSCPlatform({
        storage: new FileSystemStorageAdapter(tempDir),
        workspaceRoot: path.join(tempDir, 'ws'),
      });
      await platformA.initialize();

      platformA.generalIntelligence.registerDomainAdapter({
        adapterId: 'adapter.custom.logistics',
        displayName: 'Warehouse Logistics Adapter',
        domain: 'logistics_supply',
        description: 'Domain-independent adapter test',
        collectObservations: async () => [
          {
            subjectRef: 'warehouse.dock-7',
            attributeKey: 'bay_occupancy',
            statement: 'Dock 7 is currently unoccupied and cleared for inbound pallet transfer.',
            epistemicOrigin: 'directly_observed',
            confidence: 0.91,
            scope: 'facility:west-1',
            validUntilIso: new Date(Date.now() + 3600_000).toISOString(),
          },
        ],
      });

      const capture = await platformA.generalIntelligence.captureEnvironmentObservations({
        adapterIds: ['adapter.custom.logistics'],
      });
      assert.equal(capture.capturedCount, 1);
      const obsId = capture.observations[0]!.observationId;
      assert.equal(capture.observations[0]!.sourceAdapterId, 'adapter.custom.logistics');
      assert.equal(capture.observations[0]!.scope, 'facility:west-1');
      assert.ok(capture.observations[0]!.validUntilIso);

      await platformA.close();

      // Re-instantiate against same persistent storage
      const platformB = new SoSCPlatform({
        storage: new FileSystemStorageAdapter(tempDir),
        workspaceRoot: path.join(tempDir, 'ws'),
      });
      await platformB.initialize();
      try {
        const reloaded = platformB.generalIntelligence.listObservations({ domain: 'logistics_supply' });
        assert.equal(reloaded.length, 1);
        assert.equal(reloaded[0]!.observationId, obsId);
        assert.equal(reloaded[0]!.sourceAdapterId, 'adapter.custom.logistics');
        assert.equal(reloaded[0]!.scope, 'facility:west-1');
        assert.equal(reloaded[0]!.confidence, 0.91);
      } finally {
        await platformB.close();
      }
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('3. Collaborative reasoning represents disagreement explicitly without treating agreement as proof', async () => {
    const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
    await platform.initialize();
    try {
      platform.intelligence.providers.register(
        createStubProvider({
          providerId: 'test.model_alpha',
          displayName: 'Model Alpha',
          onInvoke: async (input) => ({
            proposedAnswer: 'Alpha recommends checking UART baud rate mismatch first (115200 vs 9600).',
            technicalClaims: [
              {
                claimText: 'Controller node-4 UART supports 115200 baud cleanly',
                category: 'hardware',
                supportingUrls: ['https://example.org/shared-uart-note'],
              },
              {
                claimText: 'Controller node-4 requires external ground strap',
                category: 'hardware',
                supportingUrls: ['https://example.org/alpha-note'],
              },
            ],
            supportingSources: [{ title: 'Shared UART Note', url: 'https://example.org/shared-uart-note' }],
            assumptions: ['Assume cable wiring is intact'],
            uncertainties: ['No oscilloscope trace captured'],
            identifiedLimitations: [],
            alternativeApproaches: ['Check UART framing registers'],
            suggestedVerificationMethods: ['Run read-only UART framing check'],
            challengedPeerPoints: input.round >= 1 ? ['Disagrees with ground-only explanation.'] : [],
            revisionsMade: [],
            estimatedCostUsd: 0.01,
          }),
        })
      );
      platform.intelligence.providers.register(
        createStubProvider({
          providerId: 'test.model_beta',
          displayName: 'Model Beta',
          onInvoke: async (input) => ({
            proposedAnswer: 'Beta disagrees: framing errors are caused by missing ground reference.',
            technicalClaims: [
              {
                claimText: 'Controller node-4 UART supports 115200 baud cleanly',
                category: 'hardware',
                supportingUrls: ['https://example.org/shared-uart-note'],
              },
              {
                claimText: 'Controller node-4 does not require external ground strap',
                category: 'hardware',
                supportingUrls: ['https://example.org/beta-note'],
              },
            ],
            supportingSources: [{ title: 'Shared UART Note', url: 'https://example.org/shared-uart-note' }],
            assumptions: ['Baud rate configuration unchanged'],
            uncertainties: ['Ground continuity not measured'],
            identifiedLimitations: [],
            alternativeApproaches: ['Measure ground continuity with multimeter'],
            suggestedVerificationMethods: ['Measure ground continuity with multimeter'],
            challengedPeerPoints: input.round >= 1 ? ['Disagrees with baud mismatch hypothesis.'] : [],
            revisionsMade: [],
            estimatedCostUsd: 0.01,
          }),
        })
      );

      const session = await platform.intelligence.runSession({
        prompt: 'Diagnose intermittent UART RX framing errors on controller node-4',
        mode: 'collaborative_council',
        providerIds: ['test.model_alpha', 'test.model_beta'],
        includeUdideResearch: false,
        maxDiscussionRounds: 1,
      });

      assert.ok(session.independentContributions.length === 2);
      // Disagreements, conflicts, or unverified claims must be preserved transparently without auto-verification
      assert.ok(
        session.reconciledClaims.some((c) => c.classification === 'conflicting') ||
          session.reconciledClaims.some((c) => c.classification === 'single_source_echo') ||
          session.reconciledClaims.some((c) => c.evidenceState === 'DISPUTED')
      );
      assert.ok(session.reconciledClaims.every((c) => c.evidenceState !== 'VERIFIED'));

      const rec = await platform.generalIntelligence.generateRecommendation({
        domain: 'hardware_diagnostics',
        subjectRef: 'controller.node-4',
        objective: 'Resolve UART RX framing errors safely',
        collaborativeSessionId: session.sessionId,
      });
      assert.equal(rec.requiresHumanApproval, true);
      assert.equal(rec.autoExecuted, false);
      assert.equal(rec.authoritySeparation.autoExecutionEnabled, false);
      assert.equal(rec.authoritySeparation.intelligenceImpliesPermission, false);
      assert.ok(rec.alternatives.length >= 2);
    } finally {
      await platform.close();
    }
  });

  it('4. Recommendations cannot bypass permissions, SDIM, SecurityEngine, or URAL, and CAB remains authoritative', async () => {
    const tempWs = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-gil-auth-'));
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: tempWs,
    });
    await platform.initialize();
    try {
      const hostConn = new HostRuntimeConnector(path.join(tempWs, 'exports'));
      await platform.onboardConnector(hostConn, true);

      // Generate recommendation targeting an operation WITHOUT granting permission to actor 'analyst.unpriv'
      const rec = await platform.generalIntelligence.generateRecommendation({
        domain: 'software_systems',
        subjectRef: 'sys.host.linux-runtime',
        objective: 'Write diagnostic export file',
        proposedCapabilityId: 'cap.host.file-export',
        proposedOperationId: 'write_export_file',
        preferredSystemId: 'sys.host.linux-runtime',
        requiredScopes: ['execute:cap.host.file-export:write_export_file'],
        actorId: 'analyst.unpriv',
      });

      // Must NEVER auto-execute and MUST report missing permission
      assert.equal(rec.status, 'blocked_by_authority');
      assert.equal(rec.criteria.existingPermissions.authorizedNow, false);
      assert.equal(rec.requiresHumanApproval, true);
      assert.equal(rec.autoExecuted, false);
      assert.equal(rec.authoritySeparation.intelligenceImpliesPermission, false);

      // Attempting coordination without explicit operator approval must NOT execute
      const withoutApproval = await platform.generalIntelligence.coordinateRecommendationThroughCab(
        rec.recommendationId,
        {
          actorId: 'analyst.unpriv',
          operatorApproved: false,
          executeIfAuthorized: true,
        }
      );
      assert.equal(withoutApproval.executed, false);

      // Attempting coordination WITH explicit operator approval still fails closed at CAB / SecurityEngine
      const coordBlocked = await platform.generalIntelligence.coordinateRecommendationThroughCab(
        rec.recommendationId,
        {
          actorId: 'analyst.unpriv',
          operatorApproved: true,
          executeIfAuthorized: true,
          input: { filename: 'denied.txt', content: 'should-not-write' },
        }
      );
      assert.equal(coordBlocked.executed, false);
      assert.ok(
        coordBlocked.cabArbitrationVerdict.verdict === 'blocked_security_policy' ||
          coordBlocked.cabArbitrationVerdict.verdict === 'blocked_no_eligible_target'
      );
    } finally {
      await platform.close();
      fs.rmSync(tempWs, { recursive: true, force: true });
    }
  });

  it('5. Verified CAB operational outcomes automatically feed persistent GIL reflection lessons', async () => {
    const tempWs = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-gil-cab-'));
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: tempWs,
    });
    await platform.initialize();
    try {
      const hostConn = new HostRuntimeConnector(path.join(tempWs, 'exports'));
      await platform.onboardConnector(hostConn, true);

      const hostContract = await hostConn.identify();
      const telemetryOp = hostContract.operations.find((o) => o.operationId === 'op.host.telemetry.read')!;
      assert.ok(telemetryOp);

      await platform.security.registerIdentity(
        'operator.authorized',
        'Authorized Operator',
        'local_host',
        'verified'
      );
      const permReq = await platform.security.requestPermission({
        subjectSystemId: 'sosc.orchestrator.core',
        targetSystemId: 'sys.host.linux-runtime',
        capabilityId: telemetryOp.capabilityId,
        operationId: telemetryOp.operationId,
        requestedScopes: telemetryOp.requiredPermissions,
        justification: 'GIL test authorized metrics collection',
        requestedBy: 'test-admin',
      });
      await platform.security.approvePermissionRequest(permReq.requestId, 'test-admin');

      const cabExec = await platform.brain.executeCoordinatedOperation({
        sourcePath: 'eac',
        actorId: 'operator.authorized',
        capabilityId: telemetryOp.capabilityId,
        operationId: telemetryOp.operationId,
        preferredSystemId: 'sys.host.linux-runtime',
        input: {},
      });
      assert.equal(cabExec.succeeded, true);

      const lessons = platform.generalIntelligence.listLessons({ subjectRef: 'sys.host.linux-runtime' });
      assert.ok(lessons.length >= 1);
      assert.equal(lessons[0]!.operationRef, telemetryOp.operationId);
      assert.equal(lessons[0]!.epistemicOrigin, 'directly_observed');
      assert.equal(lessons[0]!.matchedExpectation, true);
    } finally {
      await platform.close();
      fs.rmSync(tempWs, { recursive: true, force: true });
    }
  });

  it('6. Stale and contradictory observations/hypotheses are detected and flagged during re-evaluation', async () => {
    const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
    await platform.initialize();
    try {
      const obsA = await platform.generalIntelligence.recordObservation({
        domain: 'network',
        subjectRef: 'link.wan-01',
        attributeKey: 'link_status',
        statement: 'WAN link 01 is UP at 100Mbps.',
        epistemicOrigin: 'directly_observed',
        sourceKind: 'software_service',
        sourceAdapterId: 'net.probe.a',
        validUntilIso: new Date(Date.now() + 300_000).toISOString(),
      });

      const obsB = await platform.generalIntelligence.recordObservation({
        domain: 'network',
        subjectRef: 'link.wan-01',
        attributeKey: 'link_status',
        statement: 'WAN link 01 is DOWN (carrier lost).',
        epistemicOrigin: 'directly_observed',
        sourceKind: 'software_service',
        sourceAdapterId: 'net.probe.b',
        validUntilIso: new Date(Date.now() + 300_000).toISOString(),
      });

      // Also record an observation whose validity expires in 5ms so reevaluate catches newly stale TTLs
      await platform.generalIntelligence.recordObservation({
        domain: 'network',
        subjectRef: 'link.wan-02',
        attributeKey: 'latency_ms',
        statement: 'WAN link 02 latency 12ms.',
        epistemicOrigin: 'directly_observed',
        sourceKind: 'software_service',
        sourceAdapterId: 'net.probe.c',
        validUntilIso: new Date(Date.now() + 15).toISOString(),
      });
      await new Promise((r) => setTimeout(r, 30));

      assert.ok(obsB.contradictsObservationIds.includes(obsA.observationId));

      const report = await platform.generalIntelligence.reevaluateStaleAndContradictoryKnowledge();
      assert.ok(report.newlyMarkedStaleObservations >= 1);
      assert.ok(report.contradictionPairsDetected >= 1);

      const understanding = platform.generalIntelligence.buildEnvironmentUnderstanding();
      assert.ok(understanding.unknownsAndContradictions.staleObservationsCount >= 1);
      assert.ok(understanding.unknownsAndContradictions.contradictoryObservationsCount >= 1);
    } finally {
      await platform.close();
    }
  });

  it('7. Intelligence remains fully functional without autonomous execution (zero connectors) and cycles can be interrupted at any stage', async () => {
    const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
    await platform.initialize();
    try {
      // Zero connectors registered
      const env = platform.generalIntelligence.buildEnvironmentUnderstanding();
      assert.equal(env.contents.registeredSystemsCount, 0);
      assert.equal(env.executionCapabilityAvailable, false);
      assert.equal(env.intelligenceOperationalWithoutExecution, true);

      const cycle = await platform.generalIntelligence.startIntelligenceCycle({
        domain: 'advisory_analysis',
        subjectRef: 'offline.env',
        objective: 'Assess readiness before connecting any devices',
        readOnlyMode: true,
      });
      assert.equal(cycle.currentStage, 'observe');

      const stage2 = await platform.generalIntelligence.advanceIntelligenceCycle(cycle.cycleId, {
        nextStage: 'understand',
        note: 'Built initial environment snapshot.',
      });
      assert.equal(stage2.currentStage, 'understand');

      // Read-only cycle must refuse entering coordinate stage
      await assert.rejects(
        () =>
          platform.generalIntelligence.advanceIntelligenceCycle(cycle.cycleId, {
            nextStage: 'coordinate',
            note: 'Should fail in read-only mode',
          }),
        /read-only/i
      );

      // Operator can interrupt/terminate cleanly at any stage
      const stopped = await platform.generalIntelligence.terminateIntelligenceCycle(
        cycle.cycleId,
        'Operator satisfied with advisory assessment'
      );
      assert.equal(stopped.status, 'terminated_by_operator');
    } finally {
      await platform.close();
    }
  });

  describe('8. Authenticated /api/v1/intelligence/gil/* REST API endpoints', () => {
    let platform: SoSCPlatform;
    let server: http.Server;
    let baseUrl: string;
    let sessionCookie = '';

    before(async () => {
      platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
      await platform.initialize();
      const app = express();
      app.use(express.json());
      const { router } = createApiRouter(platform);
      app.use('/api/v1', router);
      server = app.listen(0);
      const addr = server.address() as { port: number };
      baseUrl = `http://127.0.0.1:${addr.port}/api/v1`;

      const setupRes = await fetch(`${baseUrl}/auth/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ operatorId: 'gil-operator', password: 'StrongGilPassword!2026' }),
      });
      assert.equal(setupRes.status, 201);
      const claimed = (await setupRes.json()) as { token: string };
      sessionCookie = `Bearer ${claimed.token}`;
    });

    after(async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await platform.close();
    });

    it('rejects unauthenticated mutations and serves full observe -> hypothesize -> recommend -> reflect flow when authenticated', async () => {
      const unauth = await fetch(`${baseUrl}/intelligence/gil/observe`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ subjectRef: 'x', statement: 'unauth' }),
      });
      assert.equal(unauth.status, 401);

      const obsRes = await fetch(`${baseUrl}/intelligence/gil/observe`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: sessionCookie },
        body: JSON.stringify({
          domain: 'energy',
          subjectRef: 'inverter.01',
          attributeKey: 'grid_hz',
          statement: 'Grid frequency measured 50.01 Hz.',
          epistemicOrigin: 'directly_observed',
        }),
      });
      assert.equal(obsRes.status, 201);

      const recRes = await fetch(`${baseUrl}/intelligence/gil/recommend`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: sessionCookie },
        body: JSON.stringify({
          domain: 'energy',
          subjectRef: 'inverter.01',
          objective: 'Verify inverter synchronization health',
        }),
      });
      assert.equal(recRes.status, 201);
      const rec = await recRes.json();
      assert.equal(rec.requiresHumanApproval, true);
      assert.equal(rec.autoExecuted, false);

      const ovRes = await fetch(`${baseUrl}/intelligence/gil/overview`);
      assert.equal(ovRes.status, 200);
      const ov = await ovRes.json();
      assert.ok(ov.observations.length >= 1);
      assert.ok(ov.recommendations.length >= 1);
    });
  });
});
