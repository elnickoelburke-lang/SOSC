import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import express from 'express';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import {
  AdaptiveIntelligenceEngine,
  FileSystemStorageAdapter,
  SaieCandidateInput,
  SoSCPlatform,
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

async function withTempDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'sosc-saie-test-'));
  try {
    return await fn(dir);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

test('SAIE enforces immutable non-override security boundary and integrates SDIM assurance tiers', async () => {
  const saie = new AdaptiveIntelligenceEngine();
  await saie.hydrate();

  assert.equal(saie.securityPolicy.advisoryOnly, true);
  assert.equal(saie.securityPolicy.canOverrideDeviceAuth, false);
  assert.equal(saie.securityPolicy.canOverrideCryptographicTrust, false);
  assert.equal(saie.securityPolicy.canBypassArbitrationSecurity, false);

  const candidates: SaieCandidateInput[] = [
    {
      nodeId: 'udca:node:revoked',
      systemId: 'sys.revoked',
      capabilityId: 'cap.compute',
      verificationStatus: 'VERIFIED',
      authorized: true,
      revoked: true,
      memoryUtilizationPct: 5,
      rttMs: 2,
      assuranceTier: 'tier3_secure_element',
      hardwareBacked: true,
    },
    {
      nodeId: 'udca:node:suspended',
      systemId: 'sys.suspended',
      capabilityId: 'cap.compute',
      verificationStatus: 'VERIFIED',
      authorized: true,
      suspended: true,
      memoryUtilizationPct: 8,
    },
    {
      nodeId: 'udca:node:unauth',
      systemId: 'sys.unauth',
      capabilityId: 'cap.compute',
      verificationStatus: 'VERIFIED',
      authorized: false,
      memoryUtilizationPct: 10,
    },
    {
      nodeId: 'udca:node:down',
      systemId: 'sys.down',
      capabilityId: 'cap.compute',
      verificationStatus: 'UNAVAILABLE',
      authorized: true,
      memoryUtilizationPct: 10,
    },
    {
      nodeId: 'udca:node:tier0',
      systemId: 'sys.tier0',
      capabilityId: 'cap.compute',
      verificationStatus: 'VERIFIED',
      authorized: true,
      memoryUtilizationPct: 40,
      rttMs: 25,
      assuranceTier: 'tier0_software',
      hardwareBacked: false,
      challengeLivenessVerified: false,
    },
    {
      nodeId: 'udca:node:tier3',
      systemId: 'sys.tier3',
      capabilityId: 'cap.compute',
      verificationStatus: 'VERIFIED',
      authorized: true,
      memoryUtilizationPct: 40,
      rttMs: 25,
      assuranceTier: 'tier3_secure_element',
      hardwareBacked: true,
      challengeLivenessVerified: true,
    },
  ];

  const result = saie.rankCandidates(candidates);
  assert.equal(result.advisoryOnly, true);
  assert.equal(result.evaluationMode, 'live_measured');
  assert.equal(result.excluded.length, 4);
  assert.equal(result.ranked.length, 2);
  // Tier 3 StrongBox + challenge-live peer MUST outrank equivalent Tier 0 software peer
  assert.equal(result.ranked[0].nodeId, 'udca:node:tier3');
  assert.ok(result.ranked[0].compositeScore > result.ranked[1].compositeScore);
});

test('SAIE continuous learning loop distinguishes successful vs. unsuccessful operational outcomes', async () => {
  const saie = new AdaptiveIntelligenceEngine();
  await saie.hydrate();

  const pair: SaieCandidateInput[] = [
    {
      nodeId: 'udca:node:alpha',
      systemId: 'sys.alpha',
      capabilityId: 'cap.transfer',
      verificationStatus: 'VERIFIED',
      authorized: true,
      memoryUtilizationPct: 30,
      rttMs: 20,
      assuranceTier: 'tier1_os_protected',
    },
    {
      nodeId: 'udca:node:beta',
      systemId: 'sys.beta',
      capabilityId: 'cap.transfer',
      verificationStatus: 'VERIFIED',
      authorized: true,
      memoryUtilizationPct: 45,
      rttMs: 25,
      assuranceTier: 'tier1_os_protected',
    },
  ];

  // Initially alpha wins due to lower memory & RTT
  const before = saie.rankCandidates(pair);
  assert.equal(before.ranked[0].nodeId, 'udca:node:alpha');

  // Observe repeated real failures on alpha and consistent successes on beta
  for (let i = 0; i < 8; i++) {
    await saie.recordOutcomeFeedback({
      actorId: 'sosc.orchestrator',
      sourceNodeId: 'udca:node:alpha',
      systemId: 'sys.alpha',
      capabilityId: 'cap.transfer',
      actionType: 'orchestration_step',
      succeeded: false,
      latencyMs: 420,
      contentionOccurred: true,
    });
    await saie.recordOutcomeFeedback({
      actorId: 'sosc.orchestrator',
      sourceNodeId: 'udca:node:beta',
      systemId: 'sys.beta',
      capabilityId: 'cap.transfer',
      actionType: 'orchestration_step',
      succeeded: true,
      latencyMs: 22,
      contentionOccurred: false,
    });
  }

  const after = saie.rankCandidates(pair);
  assert.equal(after.ranked[0].nodeId, 'udca:node:beta');
  assert.ok(after.ranked[0].historicalSuccessRate > 0.75);
  assert.ok(after.ranked[1].historicalSuccessRate < 0.35);
});

test('SAIE blocks data poisoning, rejects Byzantine federated updates, and supports governance rollback', async () => {
  const saie = new AdaptiveIntelligenceEngine();
  await saie.hydrate();

  // 1. Unauthenticated telemetry MUST be blocked
  const unauth = await saie.observeTelemetry({
    sourceNodeId: 'udca:node:rogue',
    sourceAuthenticated: false,
    memoryUtilizationPct: 50,
  });
  assert.equal(unauth.accepted, false);

  // 2. NaN / physically impossible feature values MUST be blocked
  const nanRes = await saie.observeTelemetry({
    sourceNodeId: 'udca:node:peer1',
    sourceAuthenticated: true,
    memoryUtilizationPct: Number.NaN,
  });
  assert.equal(nanRes.accepted, false);

  const extremeRes = await saie.observeTelemetry({
    sourceNodeId: 'udca:node:peer1',
    sourceAuthenticated: true,
    memoryUtilizationPct: 9999,
  });
  assert.equal(extremeRes.accepted, false);

  // 3. Revoked source MUST be blocked
  const revRes = await saie.observeTelemetry(
    {
      sourceNodeId: 'udca:node:revoked',
      sourceAuthenticated: true,
      memoryUtilizationPct: 40,
    },
    { isRevokedSource: true }
  );
  assert.equal(revRes.accepted, false);

  // 4. Governance checkpoint & Byzantine-resilient federated learning
  const baselineSnap = await saie.createModelSnapshot('Pre-federation baseline');
  const honestUpdate = saie.exportFederatedUpdate('udca:node:honest1');
  const honestUpdate2 = {
    ...saie.exportFederatedUpdate('udca:node:honest2'),
    connectivityWeights: honestUpdate.connectivityWeights.map((w) => w + 0.08),
  };
  const poisonedByzantine = {
    ...saie.exportFederatedUpdate('udca:node:byzantine'),
    // Adversarially inverted sign + huge norm
    connectivityWeights: honestUpdate.connectivityWeights.map((w) => -w * 50),
    shortageWeights: honestUpdate.shortageWeights.map((w) => -w * 50),
  };
  const unenrolledUpdate = saie.exportFederatedUpdate('udca:node:unenrolled');

  const agg = await saie.aggregateFederatedUpdates(
    [honestUpdate, honestUpdate2, poisonedByzantine, unenrolledUpdate],
    (nodeId) => ({
      allowed: nodeId !== 'udca:node:unenrolled',
      reason: nodeId === 'udca:node:unenrolled' ? 'Peer not enrolled' : undefined,
    })
  );
  assert.equal(agg.byzantineGuardTriggered, true);
  assert.ok(agg.acceptedPeers.includes('udca:node:honest1'));
  assert.ok(!agg.acceptedPeers.includes('udca:node:byzantine'));
  assert.ok(!agg.acceptedPeers.includes('udca:node:unenrolled'));
  assert.ok(agg.newModelVersionId);

  // 5. Governance rollback restores exact prior weights
  const rolled = await saie.rollbackToVersion(baselineSnap.versionId);
  assert.equal(rolled.versionId, baselineSnap.versionId);
  assert.equal(saie.getOverviewSnapshot().activeVersionId, baselineSnap.versionId);
  assert.ok(saie.getOverviewSnapshot().liveTelemetry.poisoningAttemptsBlocked >= 5);
});

test('SAIE controlled baseline-vs-SAIE benchmark demonstrates measurable improvement and persists across cold restart', async () => {
  await withTempDir(async (dir) => {
    const storage1 = new FileSystemStorageAdapter(path.join(dir, 'saie-store'));
    const saie1 = new AdaptiveIntelligenceEngine(storage1);
    await saie1.hydrate();

    const bench = await saie1.runBaselineComparisonBenchmark(120);
    assert.equal(bench.evaluationMode, 'controlled_benchmark');
    assert.ok(
      bench.predictionAccuracy.deltaPct > 15,
      `Expected positive prediction accuracy improvement, got ${bench.predictionAccuracy.deltaPct}%`
    );
    assert.ok(
      bench.coordinationEfficiency.deltaPct > 20,
      `Expected positive coordination efficiency improvement, got ${bench.coordinationEfficiency.deltaPct}%`
    );
    assert.ok(
      bench.failoverRecoveryQuality.deltaPct > 30,
      `Expected positive failover optimal-pick improvement, got ${bench.failoverRecoveryQuality.deltaPct}%`
    );
    assert.ok(
      bench.latencyAndOverhead.inferenceP95Ms < 15,
      `Expected fast inference latency, got p95=${bench.latencyAndOverhead.inferenceP95Ms}ms`
    );
    // Isolated benchmark MUST NOT pollute live operational counts
    assert.equal(saie1.getOverviewSnapshot().liveTelemetry.observationsIngested, 0);

    // Cold restart reloads benchmark & model versions from FileSystemStorageAdapter
    const storage2 = new FileSystemStorageAdapter(path.join(dir, 'saie-store'));
    const saie2 = new AdaptiveIntelligenceEngine(storage2);
    await saie2.hydrate();
    assert.equal(saie2.getOverviewSnapshot().lastControlledBenchmark?.episodes, 120);
    assert.ok(saie2.listModelVersions().length >= 1);
  });
});

test('SAIE REST API endpoints enforce operator authentication on mutations and serve live overview', async () => {
  const platform = new SoSCPlatform();
  await platform.initialize();
  const app = express();
  app.use(express.json());
  const passcode = `saie-pass-${crypto.randomBytes(4).toString('hex')}`;
  const { router } = createApiRouter(platform, { passcodeOverride: passcode });
  app.use('/api/v1', router);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as { port: number }).port;
  const baseUrl = `http://127.0.0.1:${port}/api/v1`;

  try {
    // Unauthenticated benchmark/rank MUST fail 401
    const unauthBench = await fetch(`${baseUrl}/saie/benchmark`, { method: 'POST' });
    assert.equal(unauthBench.status, 401);

    const login = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ operatorId: 'op.saie', password: passcode }),
    });
    const { token } = (await login.json()) as { token: string };

    const benchRes = await fetch(`${baseUrl}/saie/benchmark`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ episodes: 80 }),
    });
    assert.equal(benchRes.status, 200);
    const benchBody = (await benchRes.json()) as { evaluationMode: string; coordinationEfficiency: { deltaPct: number } };
    assert.equal(benchBody.evaluationMode, 'controlled_benchmark');
    assert.ok(benchBody.coordinationEfficiency.deltaPct > 15);

    const ovRes = await fetch(`${baseUrl}/saie/overview`);
    assert.equal(ovRes.status, 200);
    const ov = (await ovRes.json()) as { evaluationMode: string; securityBoundaryPolicy: { advisoryOnly: boolean } };
    assert.equal(ov.evaluationMode, 'live_measured');
    assert.equal(ov.securityBoundaryPolicy.advisoryOnly, true);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await platform.close();
  }
});
