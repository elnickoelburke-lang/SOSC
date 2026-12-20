import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import express from 'express';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { SoSCPlatform } from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

/**
 * Full Integrated End-to-End Verification Scenario:
 * 1. A new device enrolls via its signed Ed25519 + SDIM manifest.
 * 2. Its identity is cryptographically verified (manifest + SDIM live mutual challenge-response + replay check).
 * 3. Its capabilities are discovered via authenticated signed state snapshot sync.
 * 4. Its operational priority is assessed via resource arbitration + failover evaluation.
 * 5. SAIE produces risk prediction and adaptive Rank Assigner recommendation (with SDIM assurance).
 * 6. SoSC coordinates an authorised operation through SecurityEngine + CommunicationBus + ResourceArbitrator.
 * 7. The measured operational outcome is fed back into SAIE, measurably updating its learned posteriors & ranking.
 * 8. The device is subsequently revoked and denied participation fail-closed across sync, challenge, ranking,
 *    lease ownership (automatic lease reclamation), and re-enrollment.
 */
test('End-to-End SoSC + SDIM + SAIE integrated lifecycle from enrollment through learning to fail-closed revocation', async () => {
  const workDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sosc-e2e-sdim-saie-'));
  const coordinator = new SoSCPlatform({
    workspaceRoot: path.join(workDir, 'coord-ws'),
  });
  const edgeDevice = new SoSCPlatform({
    workspaceRoot: path.join(workDir, 'edge-ws'),
  });
  await coordinator.initialize();
  await edgeDevice.initialize();

  // Register real connectors on both nodes so real capabilities & authorised operations execute
  await coordinator.registerConnectorByType('host_runtime');
  await coordinator.registerConnectorByType('workspace_inbox');
  await coordinator.verifyCapability('sys.host.linux-runtime', 'cap.host.telemetry');
  await coordinator.verifyCapability('sys.host.linux-runtime', 'cap.workspace.file.export');
  await coordinator.verifyCapability('sys.storage.workspace-inbox', 'cap.workspace.file.receive');

  await edgeDevice.registerConnectorByType('host_runtime');
  await edgeDevice.verifyCapability('sys.host.linux-runtime', 'cap.host.telemetry');

  const app = express();
  app.use(express.json({ limit: '1mb' }));
  const passcode = `e2e-pass-${crypto.randomBytes(4).toString('hex')}`;
  const { router } = createApiRouter(coordinator, { passcodeOverride: passcode });
  app.use('/api/v1', router);

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}/api/v1`;

  try {
    const loginRes = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ operatorId: 'op.e2e', password: passcode }),
    });
    assert.equal(loginRes.status, 200);
    const { token } = (await loginRes.json()) as { token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    };

    // STEP 1: New device enrolls with its signed Ed25519 + SDIM manifest
    const edgeManifest = edgeDevice.getSignedNodeManifest();
    const edgeNodeId = edgeManifest.payload.nodeId;
    assert.ok(edgeManifest.payload.sdim);
    assert.equal(edgeManifest.payload.sdim.logicalNodeId, edgeNodeId);

    const enrollRes = await fetch(`${baseUrl}/udca/peers/register`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ manifest: edgeManifest }),
    });
    assert.equal(enrollRes.status, 201);
    const enrolledPeer = (await enrollRes.json()) as { nodeId: string; signatureVerified: boolean };
    assert.equal(enrolledPeer.nodeId, edgeNodeId);
    assert.equal(enrolledPeer.signatureVerified, true);

    // STEP 2: Identity is cryptographically verified via SDIM mutual challenge-response (+ replay rejected)
    const chRes = await fetch(`${baseUrl}/sdim/auth/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ expectedResponderNodeId: edgeNodeId, ttlSeconds: 60 }),
    });
    assert.equal(chRes.status, 201);
    const challenge = await chRes.json();
    const signedResponse = edgeDevice.sdim.respondToChallenge(challenge);

    const verifyRes = await fetch(`${baseUrl}/sdim/auth/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ response: signedResponse }),
    });
    assert.equal(verifyRes.status, 200);
    const verifyBody = (await verifyRes.json()) as { verified: boolean; responderNodeId: string };
    assert.equal(verifyBody.verified, true);
    assert.equal(verifyBody.responderNodeId, edgeNodeId);

    // Replaying the consumed challenge response MUST fail closed (403)
    const replayVerify = await fetch(`${baseUrl}/sdim/auth/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ response: signedResponse }),
    });
    assert.equal(replayVerify.status, 403);

    // STEP 3: Capabilities are discovered via authenticated signed state snapshot sync
    const edgeSnap1 = edgeDevice.getSignedNodeState();
    assert.ok(
      edgeSnap1.payload.capabilities.some(
        (c) => c.capabilityId === 'cap.host.telemetry' && c.verificationStatus === 'VERIFIED'
      )
    );
    const syncRes = await fetch(`${baseUrl}/udca/federation/sync-state`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ snapshot: edgeSnap1 }),
    });
    assert.equal(syncRes.status, 200);
    const syncBody = (await syncRes.json()) as { accepted: boolean; peerNodeId: string };
    assert.equal(syncBody.accepted, true);
    assert.equal(syncBody.peerNodeId, edgeNodeId);

    // STEP 4: Operational priority is assessed (resource arbitration lease + failover evaluation)
    const leaseRes = await fetch(`${baseUrl}/udca/leases`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        resourceKey: 'bus.telemetry.stream',
        ownerSystemId: coordinator.nodeIdentity.getNodeId(),
        requesterSystemId: 'sys.edge.telemetry',
        holderNodeId: edgeNodeId,
        mode: 'exclusive',
        priority: 75,
        ttlSeconds: 180,
        purpose: 'Authorised edge telemetry collection',
      }),
    });
    assert.equal(leaseRes.status, 201);

    const failoverRes = await fetch(`${baseUrl}/udca/coordination/evaluate-failover`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        capabilityId: 'cap.host.telemetry',
        unavailableNodeId: coordinator.nodeIdentity.getNodeId(),
      }),
    });
    assert.equal(failoverRes.status, 200);
    const failoverPlan = (await failoverRes.json()) as {
      status: string;
      candidateNodeId: string;
      saieCompositeScore?: number;
    };
    assert.equal(failoverPlan.status, 'alternate_verified_found');
    assert.equal(failoverPlan.candidateNodeId, edgeNodeId);
    assert.equal(typeof failoverPlan.saieCompositeScore, 'number');

    // STEP 5: SAIE makes a prediction and live Rank Assigner recommendation
    const riskPrediction = coordinator.saie.predictNodeRisk(edgeNodeId);
    assert.equal(riskPrediction.nodeId, edgeNodeId);
    assert.ok(riskPrediction.connectivityDegradationRisk >= 0 && riskPrediction.connectivityDegradationRisk <= 1);

    const rankBeforeRes = await fetch(`${baseUrl}/saie/rank`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ capabilityId: 'cap.host.telemetry' }),
    });
    assert.equal(rankBeforeRes.status, 200);
    const rankBefore = (await rankBeforeRes.json()) as {
      advisoryOnly: boolean;
      ranked: Array<{ nodeId: string; compositeScore: number; historicalSuccessRate: number }>;
      excluded: Array<{ nodeId: string }>;
    };
    assert.equal(rankBefore.advisoryOnly, true);
    const edgeRankedBefore = rankBefore.ranked.find((r) => r.nodeId === edgeNodeId);
    assert.ok(edgeRankedBefore, 'Newly verified edge device must appear in SAIE ranked candidates');

    // STEP 6: SoSC coordinates an authorised operation (real file export + archive orchestration plan)
    await coordinator.writeHostExportFile('e2e-telemetry-report.txt', 'SoSC SDIM+SAIE verified run');
    const feedbackCountBeforePlan = coordinator.getSaieSnapshot().liveTelemetry.feedbackRecorded;

    const planRes = await fetch(`${baseUrl}/orchestration/plans`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        title: 'Export and archive telemetry report',
        description: 'Transfer e2e-telemetry-report.txt from host exports to workspace inbox with SHA-256 verification',
        preferredPlanner: 'deterministic',
        parameters: { fileName: 'e2e-telemetry-report.txt' },
      }),
    });
    assert.equal(planRes.status, 201);
    const plan = (await planRes.json()) as { planId: string; status: string };

    if (plan.status === 'awaiting_approval') {
      const appRes = await fetch(`${baseUrl}/orchestration/plans/${plan.planId}/approve`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ reason: 'E2E operator approval' }),
      });
      assert.equal(appRes.status, 200);
    }

    const execRes = await fetch(`${baseUrl}/orchestration/plans/${plan.planId}/execute`, {
      method: 'POST',
      headers: authHeaders,
      body: '{}',
    });
    assert.equal(execRes.status, 200);
    const executedPlan = (await execRes.json()) as { status: string; verificationSummary?: { verified: boolean } };
    assert.equal(executedPlan.status, 'verified');
    assert.equal(executedPlan.verificationSummary?.verified, true);

    // STEP 7: Outcomes were automatically fed back into SAIE AND additional measured feedback shifts posteriors
    const feedbackCountAfterPlan = coordinator.getSaieSnapshot().liveTelemetry.feedbackRecorded;
    assert.ok(
      feedbackCountAfterPlan > feedbackCountBeforePlan,
      'Authorised orchestration execution must feed measured outcomes back into SAIE'
    );

    // Record measured operational feedback for the edge device and verify SAIE score adapts
    for (let i = 0; i < 4; i++) {
      const fbRes = await fetch(`${baseUrl}/saie/feedback`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          sourceNodeId: edgeNodeId,
          systemId: 'sys.host.linux-runtime',
          capabilityId: 'cap.host.telemetry',
          actionType: 'orchestration_step',
          succeeded: true,
          latencyMs: 12,
        }),
      });
      assert.equal(fbRes.status, 201);
    }

    const rankAfterRes = await fetch(`${baseUrl}/saie/rank`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ capabilityId: 'cap.host.telemetry' }),
    });
    const rankAfter = (await rankAfterRes.json()) as {
      ranked: Array<{ nodeId: string; compositeScore: number; historicalSuccessRate: number; historicalSamples: number }>;
    };
    const edgeRankedAfter = rankAfter.ranked.find((r) => r.nodeId === edgeNodeId)!;
    assert.equal(edgeRankedAfter.historicalSamples, 4);
    assert.ok(edgeRankedAfter.historicalSuccessRate > edgeRankedBefore.historicalSuccessRate);

    // STEP 8: Device is revoked and immediately denied participation fail-closed everywhere
    const revokeRes = await fetch(`${baseUrl}/sdim/revocations`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        targetNodeId: edgeNodeId,
        reason: 'E2E security revocation drill',
      }),
    });
    assert.equal(revokeRes.status, 201);
    const revokeBody = (await revokeRes.json()) as { reclaimedLeaseIds: string[] };
    assert.equal(revokeBody.reclaimedLeaseIds.length, 1, 'Held exclusive lease MUST be reclaimed on revocation');

    // 8a. Revoked device cannot sync state snapshots (403)
    const edgeSnap2 = edgeDevice.getSignedNodeState();
    const deniedSync = await fetch(`${baseUrl}/udca/federation/sync-state`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ snapshot: edgeSnap2 }),
    });
    assert.equal(deniedSync.status, 403);

    // 8b. Revoked device cannot verify SDIM challenges (403)
    const ch2Res = await fetch(`${baseUrl}/sdim/auth/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ expectedResponderNodeId: edgeNodeId }),
    });
    const ch2 = await ch2Res.json();
    const resp2 = edgeDevice.sdim.respondToChallenge(ch2);
    const deniedVerify = await fetch(`${baseUrl}/sdim/auth/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ response: resp2 }),
    });
    assert.equal(deniedVerify.status, 403);

    // 8c. SAIE Rank Assigner hard-excludes the revoked device (never present in ranked)
    const rankAfterRevokeRes = await fetch(`${baseUrl}/saie/rank`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ capabilityId: 'cap.host.telemetry' }),
    });
    const rankAfterRevoke = (await rankAfterRevokeRes.json()) as {
      ranked: Array<{ nodeId: string }>;
      excluded: Array<{ nodeId: string; excludedReason?: string }>;
    };
    assert.equal(
      rankAfterRevoke.ranked.some((r) => r.nodeId === edgeNodeId),
      false,
      'Revoked device must NEVER appear in SAIE ranked recommendations'
    );
    assert.equal(
      rankAfterRevoke.excluded.some((e) => e.nodeId === edgeNodeId),
      true,
      'Revoked device must appear in SAIE security-excluded list'
    );

    // 8d. Revoked device cannot re-enroll (400/403)
    const reEnrollRes = await fetch(`${baseUrl}/udca/peers/register`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ manifest: edgeManifest }),
    });
    assert.ok(reEnrollRes.status >= 400, 'Revoked device must be blocked from re-enrollment');

    // 8e. Live UDCA conformance suite passes including new SDIM & SAIE checks
    const conformance = await coordinator.runUdcaConformance();
    assert.equal(conformance.summary.failed, 0);
    assert.equal(
      conformance.checks.find((c) => c.checkId === 'udca.sdim.protected_identity_and_challenge')?.status,
      'pass'
    );
    assert.equal(
      conformance.checks.find((c) => c.checkId === 'udca.saie.advisory_boundary_and_ranking')?.status,
      'pass'
    );
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await coordinator.close();
    await edgeDevice.close();
    await fs.rm(workDir, { recursive: true, force: true });
  }
});
