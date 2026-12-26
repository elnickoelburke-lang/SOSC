import assert from 'node:assert/strict';
import express from 'express';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { FileSystemStorageAdapter, ORCHESTRATOR_SYSTEM_ID, SoSCPlatform } from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

async function withTempDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'sosc-eac-test-'));
  try {
    return await fn(dir);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

async function startTestServer(platform: SoSCPlatform) {
  const app = express();
  app.use(express.json());
  const { router } = createApiRouter(platform, { passcodeOverride: 'eac-test-passcode-1234' });
  app.use('/api/v1', router);

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const baseUrl = `http://127.0.0.1:${port}/api/v1`;

  const loginRes = await fetch(`${baseUrl}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ operatorId: 'operator.eac', password: 'eac-test-passcode-1234' }),
  });
  const loginBody = (await loginRes.json()) as { token: string };
  assert.equal(loginRes.status, 200);

  return {
    baseUrl,
    token: loginBody.token,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

test('EAC executes full 6-stage lifecycle across dynamically discovered USIC actions and feeds outcomes to SAIE', async () => {
  await withTempDir(async (dir) => {
    const platform = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(path.join(dir, 'store')),
      workspaceRoot: path.join(dir, 'workspace'),
      sdimVaultSecret: 'eac-test-sdim-vault-secret-32chars',
    });
    await platform.initialize();
    await platform.registerConnectorByType('host_runtime');
    await platform.registerConnectorByType('external_sdk');

    // Grant explicit data:transform permission required for op.sdk.normalize
    const sdkPerm = await platform.security.requestPermission({
      subjectSystemId: ORCHESTRATOR_SYSTEM_ID,
      targetSystemId: 'sys.sdk.text-processor-01',
      capabilityId: 'cap.text.normalize',
      requestedScopes: ['data:transform'],
      justification: 'Authorize EAC 6-stage lifecycle text normalization test',
      requestedBy: 'operator.admin',
    });
    await platform.security.approvePermissionRequest(sdkPerm.requestId, 'operator.admin', 'Approved');

    const srv = await startTestServer(platform);
    try {
      // Unauthenticated command submission MUST fail closed (401)
      const unauthRes = await fetch(`${srv.baseUrl}/eac/commands`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          steps: [{ actionId: 'eac.sdim.challenge_self' }],
        }),
      });
      assert.equal(unauthRes.status, 401);

      // Action Library dynamically discovers built-in + live USIC operations
      const actionsRes = await fetch(`${srv.baseUrl}/eac/actions`);
      const actionsBody = (await actionsRes.json()) as { actions: any[] };
      assert.ok(actionsBody.actions.some((a) => a.actionId === 'eac.sdim.challenge_self'));
      assert.ok(
        actionsBody.actions.some(
          (a) => a.actionId === 'usic:sys.sdk.text-processor-01:op.sdk.normalize' && a.ready === true
        )
      );

      const saieBefore = platform.saie.getOverviewSnapshot().liveTelemetry.feedbackRecorded;

      // Issue a real 2-step command sequence
      const cmdRes = await fetch(`${srv.baseUrl}/eac/commands`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${srv.token}`,
        },
        body: JSON.stringify({
          title: 'Verify identity and normalize operational payload',
          steps: [
            { actionId: 'eac.sdim.challenge_self' },
            {
              actionId: 'usic:sys.sdk.text-processor-01:op.sdk.normalize',
              parameters: { text: '  SoSC   EAC   Operational   Payload  ' },
            },
          ],
          priority: 75,
        }),
      });
      assert.equal(cmdRes.status, 201);
      const exec = (await cmdRes.json()) as any;
      assert.equal(exec.status, 'completed');
      assert.equal(exec.stepResults.length, 2);
      assert.equal(exec.stepResults[0].verified, true);
      assert.equal(exec.stepResults[1].verified, true);
      assert.ok(exec.stepResults[1].outputDigestSha256);

      // All 6 lifecycle stages must be present and passed
      const stageNames = exec.lifecycleTrace.map((t: any) => t.stage);
      assert.deepEqual(stageNames, [
        'receive_command',
        'sdim_identity_and_permissions',
        'saie_condition_assessment',
        'sosc_resource_coordination',
        'agent_subsystem_execution',
        'verify_and_record',
      ]);
      assert.equal(exec.saieAdvisory.advisoryOnly, true);
      assert.equal(exec.feedbackRecordedInSaie, true);
      assert.equal(exec.auditRecorded, true);

      const saieAfter = platform.saie.getOverviewSnapshot().liveTelemetry.feedbackRecorded;
      assert.ok(saieAfter >= saieBefore + 2, 'SAIE must record real execution feedback for each step');
    } finally {
      await srv.close();
      await platform.close();
    }
  });
});

test('EAC enforces approval gates, time-bounded privilege elevation, revocation, and fail-closed peer blocking', async () => {
  await withTempDir(async (dir) => {
    const hostA = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(path.join(dir, 'storeA')),
      sdimVaultSecret: 'eac-test-hostA-vault-secret-32chars',
    });
    const hostB = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(path.join(dir, 'storeB')),
      sdimVaultSecret: 'eac-test-hostB-vault-secret-32chars',
    });
    await hostA.initialize();
    await hostB.initialize();

    await hostA.federation.registerVerifiedPeer({
      manifest: hostB.getSignedNodeManifest(),
      localNodeId: hostA.nodeIdentity.getNodeId(),
      localTransports: ['http', 'rest'],
    });
    const peerIdB = hostB.sdim.getLogicalNodeId();

    const srv = await startTestServer(hostA);
    try {
      // 1. Elevated action pauses fail-closed in awaiting_approval (202)
      const keyVersionBefore = hostA.sdim.getKeyVersion();
      const pendingRes = await fetch(`${srv.baseUrl}/eac/commands`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${srv.token}`,
        },
        body: JSON.stringify({
          title: 'Rotate local operational key',
          steps: [
            {
              actionId: 'eac.sdim.rotate_local_key',
              parameters: { reason: 'EAC approval test rotation' },
            },
          ],
        }),
      });
      assert.equal(pendingRes.status, 202);
      const pendingExec = (await pendingRes.json()) as any;
      assert.equal(pendingExec.status, 'awaiting_approval');
      assert.equal(hostA.sdim.getKeyVersion(), keyVersionBefore, 'Key must NOT rotate before approval');

      // 2. Explicit approval resumes execution and rotates key preserving logicalNodeId
      const logicalIdBefore = hostA.sdim.getLogicalNodeId();
      const approveRes = await fetch(`${srv.baseUrl}/eac/approvals/${pendingExec.executionId}/approve`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${srv.token}`,
        },
        body: JSON.stringify({ reason: 'Approved during scheduled key maintenance' }),
      });
      assert.equal(approveRes.status, 200);
      const approvedExec = (await approveRes.json()) as any;
      assert.equal(approvedExec.status, 'completed');
      assert.equal(hostA.sdim.getKeyVersion(), keyVersionBefore + 1);
      assert.equal(hostA.sdim.getLogicalNodeId(), logicalIdBefore);

      // 3. Grant time-bounded elevation -> elevated action executes immediately without pending gate
      const elevRes = await fetch(`${srv.baseUrl}/eac/elevations`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${srv.token}`,
        },
        body: JSON.stringify({
          level: 'elevated',
          ttlSeconds: 300,
          justification: 'Maintenance window elevation',
        }),
      });
      assert.equal(elevRes.status, 201);
      const grant = (await elevRes.json()) as any;

      const elevatedCmdRes = await fetch(`${srv.baseUrl}/eac/commands`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${srv.token}`,
        },
        body: JSON.stringify({
          title: 'Toggle local fallback via elevation grant',
          steps: [{ actionId: 'eac.hybrid.set_mode', parameters: { localOnly: true } }],
          elevationGrantId: grant.elevationId,
        }),
      });
      assert.equal(elevatedCmdRes.status, 201);
      const elevatedExec = (await elevatedCmdRes.json()) as any;
      assert.equal(elevatedExec.status, 'completed');
      assert.equal(elevatedExec.sdimCheck.elevationGrantId, grant.elevationId);

      // 4. Revoke elevation -> same elevated command now pauses for approval again
      const revokeElevRes = await fetch(`${srv.baseUrl}/eac/elevations/${grant.elevationId}/revoke`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${srv.token}`,
        },
        body: JSON.stringify({ reason: 'Maintenance window closed' }),
      });
      assert.equal(revokeElevRes.status, 200);

      const postRevokeRes = await fetch(`${srv.baseUrl}/eac/commands`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${srv.token}`,
        },
        body: JSON.stringify({
          steps: [{ actionId: 'eac.hybrid.set_mode', parameters: { localOnly: false } }],
          elevationGrantId: grant.elevationId,
        }),
      });
      assert.equal(postRevokeRes.status, 202);

      // 5. Revoke federated peer -> any EAC command targeting that peer MUST fail closed (403)
      await hostA.revokePeerAndReclaimLeases(peerIdB, 'Compromised peer test', 'operator.eac');
      const revokedPeerCmd = await fetch(`${srv.baseUrl}/eac/commands`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${srv.token}`,
        },
        body: JSON.stringify({
          steps: [
            {
              actionId: 'eac.federation.sync_peers',
              targetNodeId: peerIdB,
              parameters: { peerNodeId: peerIdB },
            },
          ],
        }),
      });
      assert.equal(revokedPeerCmd.status, 403);
      const deniedBody = (await revokedPeerCmd.json()) as any;
      assert.equal(deniedBody.status, 'denied');
      assert.match(deniedBody.sdimCheck.reason, /REVOKED/i);
    } finally {
      await srv.close();
      await hostA.close();
      await hostB.close();
    }
  });
});

test('EAC conditional automations evaluate real SoSC state, persist across cold restarts, and support recovery', async () => {
  await withTempDir(async (dir) => {
    const storePath = path.join(dir, 'store');
    const platform1 = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(storePath),
      sdimVaultSecret: 'eac-auto-persist-vault-secret-32c',
    });
    await platform1.initialize();

    const rule = await platform1.eac.createAutomation({
      name: 'Checkpoint SAIE when hybrid enters local fallback',
      description: 'Captures rollback snapshot automatically upon local fallback condition.',
      triggerType: 'conditional_trigger',
      condition: { metric: 'hybrid_local_fallback' },
      steps: [{ actionId: 'eac.saie.checkpoint_model', parameters: { reason: 'Fallback condition triggered' } }],
      createdBy: 'operator.eac',
    });

    // Condition is NOT met initially (mode is hybrid)
    const eval1 = await platform1.eac.evaluateAndRunAutomation(rule.ruleId, 'operator.eac', false);
    assert.equal(eval1.triggered, false);
    assert.equal(eval1.conditionEvaluation?.matched, false);

    // Transition hybrid coordinator to local fallback -> condition matches and executes full pipeline
    platform1.hybrid.reportCentralServiceAvailability(false);
    const eval2 = await platform1.eac.evaluateAndRunAutomation(rule.ruleId, 'operator.eac', false);
    assert.equal(eval2.triggered, true);
    assert.equal(eval2.execution?.status, 'completed');
    assert.equal(eval2.rule.runCount, 1);

    const execId = eval2.execution!.executionId;
    await platform1.close();

    // Cold restart verifies execution history & automation rule persisted cleanly to disk
    const platform2 = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(storePath),
      sdimVaultSecret: 'eac-auto-persist-vault-secret-32c',
    });
    await platform2.initialize();

    const persistedExec = platform2.eac.getExecution(execId);
    assert.ok(persistedExec, 'Execution record must persist across cold restart');
    assert.equal(persistedExec.status, 'completed');
    assert.equal(platform2.eac.listAutomations().length, 1);

    // Recovery retry resubmits through full 6-stage pipeline
    const recovered = await platform2.eac.recoverExecution(execId, 'retry_command', 'operator.eac');
    assert.equal(recovered.recoveryAction, 'retry_command');
    assert.equal((recovered.result as any).status, 'completed');

    await platform2.close();
  });
});
