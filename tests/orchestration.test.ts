import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import {
  MemoryStorageAdapter,
  SoSCPlatform,
} from '../src/core/index.js';

describe('Domains 6 & 7: Genuine Orchestration, Real Disk File Transfer & Hybrid Fallback', () => {
  const tempWorkspace = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-orch-test-'));

  after(() => {
    fs.rmSync(tempWorkspace, { recursive: true, force: true });
  });

  it('starts clean with 0 systems and refuses to plan when no capabilities exist', async () => {
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: tempWorkspace,
    });
    await platform.initialize();
    try {
      assert.equal(platform.registry.listSystems().length, 0);
      await assert.rejects(
        () =>
          platform.orchestration.createExecutionPlan({
            title: 'Collect live host OS telemetry',
            description: 'Query host telemetry',
            requestedBy: 'operator.test',
          }),
        /No capabilities are currently registered/
      );
    } finally {
      await platform.close();
    }
  });

  it('executes a verified 3-step disk-to-disk transfer with real SHA-256 verification and promotes 5-stage evidence', async () => {
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: tempWorkspace,
    });
    await platform.initialize();
    try {
      await platform.registerConnectorByType('host_runtime');
      await platform.registerConnectorByType('workspace_inbox');

      // Stage an actual file on disk in exports/
      const staged = await platform.writeHostExportFile(
        'dispatch-manifest.json',
        JSON.stringify({ generatedBy: 'test-suite', verified: true }, null, 2)
      );
      assert.ok(staged.sha256.length === 64);

      // Create plan — must require explicit approval before executing protected operations
      const plan = await platform.orchestration.createExecutionPlan({
        title: 'Transfer dispatch-manifest.json from host export workspace to inbox',
        description: 'Read real disk file, transfer over data plane, and verify SHA-256 on disk.',
        requestedBy: 'operator.test',
        preferredPlanner: 'deterministic',
        parameters: { fileName: 'dispatch-manifest.json' },
      });
      assert.equal(plan.status, 'awaiting_approval');
      assert.equal(plan.steps.length, 3);

      // Attempting execution before approval MUST fail
      await assert.rejects(
        () => platform.orchestration.executePlan(plan.planId, platform.getOrchestratorSessionToken()),
        /requires explicit user approval/
      );

      // Approve and execute
      await platform.orchestration.approvePlan(plan.planId, 'operator.admin', 'Approved for real transfer');
      const executed = await platform.orchestration.executePlan(plan.planId, platform.getOrchestratorSessionToken());
      assert.equal(executed.status, 'verified');
      assert.equal(executed.verificationSummary?.verified, true);
      assert.equal(executed.results.length, 3);
      assert.ok(executed.results.every((r) => r.status === 'completed'));

      // Verify 5-stage evidence promoted on exercised capability
      const hostExportCap = platform.registry
        .listCapabilities()
        .find((c) => c.capability.capabilityId === 'cap.workspace.file.export');
      assert.equal(hostExportCap?.verificationEvidence?.endToEndVerified, true);

      // Verify file physically exists in inbox/ with exact contents
      const inboxPath = path.join(tempWorkspace, 'inbox', 'dispatch-manifest.json');
      assert.equal(fs.existsSync(inboxPath), true);
      const inboxContent = fs.readFileSync(inboxPath, 'utf8');
      assert.ok(inboxContent.includes('"generatedBy": "test-suite"'));
    } finally {
      await platform.close();
    }
  });

  it('fails honestly when asked to transfer a file that does not exist on disk', async () => {
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: tempWorkspace,
    });
    await platform.initialize();
    try {
      await platform.registerConnectorByType('host_runtime');
      await platform.registerConnectorByType('workspace_inbox');

      const plan = await platform.orchestration.createExecutionPlan({
        title: 'Transfer missing-file.json from host to inbox',
        description: 'Attempt to transfer a nonexistent file.',
        requestedBy: 'operator.test',
        parameters: { fileName: 'missing-file.json' },
      });
      await platform.orchestration.approvePlan(plan.planId, 'operator.admin');
      const failed = await platform.orchestration.executePlan(plan.planId, platform.getOrchestratorSessionToken());
      assert.equal(failed.status, 'failed');
      assert.equal(failed.results[0].status, 'failed');
      assert.match(failed.results[0].error?.message ?? '', /does not exist|not found/i);
    } finally {
      await platform.close();
    }
  });

  it('Domain 7 HybridCoordinator preserves local subsystems in local_fallback mode and reports single-node reconciliation scope', async () => {
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: tempWorkspace,
    });
    await platform.initialize();
    try {
      await platform.registerConnectorByType('host_runtime');

      const fallbackState = platform.hybrid.reportCentralServiceAvailability(false);
      assert.equal(fallbackState.mode, 'local_fallback');
      assert.ok(fallbackState.localSubsystems.some((s) => s.systemId === 'sys.host.linux-runtime' && s.localStatus === 'autonomous_ready'));

      platform.hybrid.enqueueOfflineMutation('registry', 'sys.host.linux-runtime', 'upsert');
      assert.equal(platform.hybrid.getState().pendingSyncMutations.filter((m) => !m.synced).length, 1);

      platform.hybrid.reportCentralServiceAvailability(true);
      const syncResult = platform.hybrid.reconcilePendingMutations();
      assert.equal(syncResult.reconciledCount, 1);
      assert.equal(syncResult.remaining, 0);
      assert.equal(syncResult.scope, 'single_node_local_queue');
      assert.equal(platform.hybrid.getState().mode, 'hybrid');
      assert.equal(platform.hybrid.getState().peerNodesCount, 0);
    } finally {
      await platform.close();
    }
  });
});
