import assert from 'node:assert/strict';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import {
  createDacpKeyPair,
  createSignedArr,
  DACP_SCOPE,
  ExternalTextProcessorConnector,
  FileSystemStorageAdapter,
  SoSCPlatform,
  UOIC_IR_VERSION,
  WorkspaceInboxConnector,
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

describe('Universal Operational Intelligence Architecture (Catalogue + UOIC + UECL + ARE)', () => {
  let platform: SoSCPlatform;
  let server: http.Server;
  let baseUrl: string;
  let operatorToken: string;
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-ops-intel-'));
  const dataDir = path.join(tempRoot, 'data');
  const workspaceDir = path.join(tempRoot, 'workspace');

  before(async () => {
    platform = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(dataDir),
      workspaceRoot: workspaceDir,
    });
    await platform.initialize();

    const app = express();
    app.use(express.json());
    const { router, sessionGuard } = createApiRouter(platform, { passcodeOverride: '' });
    await sessionGuard.hydrate();
    app.use('/api/v1', router);

    await new Promise<void>((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        if (addr && typeof addr === 'object') {
          baseUrl = `http://127.0.0.1:${addr.port}/api/v1`;
        }
        resolve();
      });
    });

    const claimRes = await fetch(`${baseUrl}/auth/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ operatorId: 'operator.ops-test', password: 'StrongOpsPassword!2026' }),
    });
    assert.equal(claimRes.status, 201);
    const claimed = (await claimRes.json()) as { token: string };
    operatorToken = claimed.token;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await platform.close();
    fs.rmSync(tempRoot, { recursive: true, force: true });
  });

  it('1. Source-code consolidation audit reports zero duplicate engines and maps existing SoSC subsystems', () => {
    const audit = platform.operations.getConsolidationAuditReport();
    assert.equal(audit.versions.uoicIr, UOIC_IR_VERSION);
    assert.ok(audit.consolidationMap.length >= 8);
    assert.ok(
      audit.consolidationMap.some((e) =>
        e.existingSourceFiles.includes('src/core/brain/central-brain.ts')
      )
    );
    assert.ok(
      audit.architecturalInvariants.some((i) => i.includes('Zero duplicate execution engines'))
    );
  });

  it('2. Two-Layer Catalogue separates Layer A generic operations from Layer B manufacturer implementations', () => {
    const layerA = platform.operations.catalogue.listGenericOperations();
    const layerB = platform.operations.catalogue.listManufacturerImplementations();
    assert.ok(layerA.length >= 10, 'Expected at least 10 Layer A generic operations');
    assert.ok(layerB.length >= 12, 'Expected at least 12 Layer B manufacturer implementations');

    const layerAKeys = new Set(layerA.map((op) => op.operationKey));
    for (const impl of layerB) {
      assert.ok(layerAKeys.has(impl.operationKey), `Orphan Layer B impl ${impl.implementationId}`);
    }
  });

  it('3. UOIC parses natural-language and structured intents and fails cleanly on unknown intent', async () => {
    const irNatural = await platform.operations.uoic.compile({
      intentText: 'inspect host telemetry',
      actorId: 'operator.ops-test',
    });
    assert.equal(irNatural.irVersion, UOIC_IR_VERSION);
    assert.equal(irNatural.genericOperation.operationKey, 'op.host.inspect_telemetry');
    assert.equal(irNatural.executable, true);

    const irUnknown = await platform.operations.uoic.compile({
      intentText: 'teleport quantum spacecraft warp drive',
      actorId: 'operator.ops-test',
    });
    assert.equal(irUnknown.executable, false);
    assert.ok(irUnknown.blockingReasons.length > 0);
  });

  it('4. Strict separation of compilation from execution (compile causes zero URAL leases or side effects)', async () => {
    const leasesBefore = platform.arbitrator.listLeases(false).length;
    const ir = await platform.operations.uoic.compile({
      operationKey: 'op.security.verify_sdim_identity',
      actorId: 'operator.ops-test',
    });
    const leasesAfter = platform.arbitrator.listLeases(false).length;
    assert.equal(leasesAfter, leasesBefore);
    assert.equal(ir.executable, true);
    assert.equal(ir.instructions.length, 1);
  });

  it('5. Independent UOIC-IR v1.0 validator accepts valid IR and rejects tampered/invalid IR', async () => {
    const ir = await platform.operations.uoic.compile({
      operationKey: 'op.host.inspect_telemetry',
      actorId: 'operator.ops-test',
    });
    const validReport = platform.operations.uoic.validateIR(ir);
    assert.equal(validReport.valid, true);
    assert.equal(validReport.errors.length, 0);

    const tampered = { ...ir, irVersion: '9.9.9', instructions: [] };
    const invalidReport = platform.operations.uoic.validateIR(tampered as unknown as typeof ir);
    assert.equal(invalidReport.valid, false);
    assert.ok(invalidReport.errors.length >= 2);

    const execRes = await platform.operations.uecl.executeCompiledIR(tampered as unknown as typeof ir, {
      actorId: 'operator.ops-test',
    });
    assert.equal(execRes.succeeded, false);
    assert.equal(execRes.status, 'denied');
    assert.equal(execRes.error?.code, 'INVALID_UOIC_IR');
  });

  it('6. UECL inspects live target environment and exposes Progressive Integration Tiers 1..5 honestly', async () => {
    const profile = await platform.operations.uecl.inspectTargetEnvironment();
    assert.equal(profile.progressiveIntegrationTiers.length, 5);
    assert.equal(profile.progressiveIntegrationTiers[0]!.tier, 1);
    assert.equal(profile.progressiveIntegrationTiers[0]!.available, true);
    const tier5 = profile.progressiveIntegrationTiers.find((t) => t.tier === 5)!;
    assert.equal(tier5.available, false);
    assert.equal(tier5.provenanceLevel, 'declared');
  });

  it('7. Generic-to-specific protocol translation compiles Siemens Modbus TCP & Rockwell frames via UPF', async () => {
    const siemensModbus = await platform.operations.are.executeSingleAction(
      {
        operationKey: 'op.industrial.read_plc_registers',
        preferredManufacturerId: 'siemens',
        parameters: { unitId: 1, startAddress: 100, quantity: 4 },
        actorId: 'operator.ops-test',
      },
      { explicitApprovalGranted: true, approvedBy: 'operator.ops-test' }
    );
    assert.equal(siemensModbus.ir.selectedImplementation?.manufacturerId, 'siemens');
    assert.equal(siemensModbus.execution.succeeded, true);
    assert.equal(siemensModbus.execution.verification.verified, true);
    assert.equal(siemensModbus.execution.output?.protocolFamily, 'modbus_tcp');
    assert.equal((siemensModbus.execution.output?.verifiedSelfDecode as any)?.identified, true);
    assert.ok(
      typeof siemensModbus.execution.output?.frameHex === 'string' &&
        siemensModbus.execution.output.frameHex.length >= 24
    );

    const rockwellModbus = await platform.operations.uoic.compile({
      operationKey: 'op.industrial.read_plc_registers',
      preferredManufacturerId: 'rockwell_automation',
      parameters: { unitId: 2, startAddress: 0, quantity: 2 },
      actorId: 'operator.ops-test',
    });
    assert.equal(rockwellModbus.selectedImplementation?.manufacturerId, 'rockwell_automation');
  });

  it('8. Mode A Single Action executes live host telemetry & SDIM cryptographic self-attestation with SHA-256 verification', async () => {
    const hostRes = await platform.operations.are.executeSingleAction({
      operationKey: 'op.host.inspect_telemetry',
      actorId: 'operator.ops-test',
    });
    assert.equal(hostRes.execution.succeeded, true);
    assert.equal(hostRes.execution.status, 'completed');
    assert.equal(hostRes.execution.uralArbitrated, true);
    assert.equal(hostRes.execution.verification.verified, true);
    assert.equal(hostRes.execution.verification.outputDigestSha256.length, 64);
    assert.ok(typeof hostRes.execution.output?.hostname === 'string');

    const sdimRes = await platform.operations.are.executeSingleAction({
      operationKey: 'op.security.verify_sdim_identity',
      actorId: 'operator.ops-test',
    });
    assert.equal(sdimRes.execution.succeeded, true);
    assert.equal(sdimRes.execution.output?.verified, true);
    assert.equal(sdimRes.execution.output?.lifecycleState, 'ENROLLED_ACTIVE');
  });

  it('9. Unsupported/unavailable capabilities (Tier 5 firmware, Samsung Knox, Windows WHQL on Linux) fail closed and never emulate hardware', async () => {
    const fwIr = await platform.operations.uoic.compile({
      operationKey: 'op.firmware.write_bootloader_flash',
      parameters: { imageSha256: 'a'.repeat(64) },
      actorId: 'operator.ops-test',
    });
    assert.equal(fwIr.executable, false);
    assert.ok(
      fwIr.selectedTarget.capabilityState === 'DECLARED' ||
        fwIr.selectedTarget.capabilityState === 'UNAVAILABLE'
    );

    const knoxIr = await platform.operations.uoic.compile({
      operationKey: 'op.mobile.inspect_knox_posture',
      preferredManufacturerId: 'samsung',
      actorId: 'operator.ops-test',
    });
    assert.equal(knoxIr.executable, false);

    if (process.platform !== 'win32') {
      const winIr = await platform.operations.uoic.compile({
        operationKey: 'op.windows.inspect_driver_integrity',
        actorId: 'operator.ops-test',
      });
      assert.equal(winIr.executable, false);
    }

    const strictHwIr = await platform.operations.uoic.compile({
      operationKey: 'op.host.inspect_telemetry',
      requireHardwareVerified: true,
      actorId: 'operator.ops-test',
    });
    assert.equal(strictHwIr.executable, false);
    assert.ok(strictHwIr.blockingReasons.some((r) => r.includes('hardware_verified')));
  });

  it('10. Permission enforcement blocks unauthorized USIC execution until explicit SecurityEngine grant is issued', async () => {
    const textConn = new ExternalTextProcessorConnector();
    await platform.onboardConnector(textConn, true);

    const beforeGrant = await platform.operations.uoic.compile({
      operationKey: 'op.data.process_text_digest',
      parameters: { text: 'SoSC Universal Intelligence', mode: 'uppercase' },
      actorId: 'operator.ops-test',
    });
    assert.equal(beforeGrant.selectedImplementation?.executionMethod, 'usic_bus_operation');
    assert.equal(beforeGrant.authorizationCheck.authorized, false);
    assert.ok(beforeGrant.authorizationCheck.missingPermissions.length > 0);
    assert.equal(beforeGrant.executable, false);

    const req = await platform.security.requestPermission({
      subjectSystemId: 'sosc.orchestrator.core',
      targetSystemId: 'sys.sdk.text-processor-01',
      capabilityId: 'cap.text.normalize',
      requestedScopes: ['data:transform'],
      justification: 'Authorize UOIC/UECL text transformation test',
      requestedBy: 'operator.ops-test',
    });
    await platform.security.approvePermissionRequest(req.requestId, 'operator.ops-test');

    const afterGrant = await platform.operations.are.executeSingleAction({
      operationKey: 'op.data.process_text_digest',
      parameters: { text: 'SoSC Universal Intelligence', mode: 'uppercase' },
      actorId: 'operator.ops-test',
    });
    assert.equal(afterGrant.ir.executable, true);
    assert.equal(afterGrant.execution.succeeded, true);
    assert.equal(afterGrant.execution.uralArbitrated, true);
    assert.ok(typeof afterGrant.execution.output?.sha256 === 'string');
  });

  it('11. URAL integration enforces exclusive resource contention for both Mode A actions and Mode B routines', async () => {
    const resourceKey = 'host:telemetry:local';
    const leaseRes = await platform.arbitrator.requestLease({
      resourceKey,
      ownerSystemId: platform.nodeIdentity.getNodeId(),
      requesterSystemId: 'sys.competing.actor',
      holderNodeId: platform.nodeIdentity.getNodeId(),
      mode: 'exclusive',
      priority: 95,
      ttlSeconds: 120,
      purpose: 'Simulate competing exclusive workload',
      queueIfBusy: false,
    });
    assert.equal(leaseRes.granted, true);
    const leaseId = leaseRes.lease!.leaseId;

    const blockedSingle = await platform.operations.are.executeSingleAction({
      operationKey: 'op.host.inspect_telemetry',
      actorId: 'operator.ops-test',
    });
    assert.equal(blockedSingle.execution.succeeded, false);
    assert.equal(blockedSingle.execution.status, 'blocked_resource_contention');

    const routine = await platform.operations.are.createRoutine({
      name: 'Contention-Aware Host Sweep',
      createdBy: 'operator.ops-test',
      trigger: { kind: 'manual_sequence' },
      resourceAwareScheduling: { deferOnContention: true, priority: 40 },
      steps: [{ stepId: 's1', compileRequest: { operationKey: 'op.host.inspect_telemetry' } }],
      autoApproveStandard: true,
    });
    const deferredRun = await platform.operations.are.triggerRoutineRun(routine.routineId, 'test_contention');
    assert.equal(deferredRun.status, 'deferred_contention');

    await platform.arbitrator.releaseLeaseWithPromotion(leaseId, { actorSystemId: 'sys.competing.actor' });
    const okRun = await platform.operations.are.triggerRoutineRun(routine.routineId, 'test_after_release');
    assert.equal(okRun.status, 'succeeded');
  });

  it('12. Mode B supports dependency-based multi-step DAG sequencing, cyclic rejection, and maxExecutions stop condition', async () => {
    await assert.rejects(
      () =>
        platform.operations.are.createRoutine({
          name: 'Cyclic Invalid Routine',
          createdBy: 'operator.ops-test',
          trigger: { kind: 'manual_sequence' },
          steps: [
            { stepId: 'a', dependsOnStepIds: ['b'], compileRequest: { operationKey: 'op.host.inspect_telemetry' } },
            { stepId: 'b', dependsOnStepIds: ['a'], compileRequest: { operationKey: 'op.network.inspect_interfaces' } },
          ],
          autoApproveStandard: true,
        }),
      /Cyclic step dependency/
    );

    const dagRoutine = await platform.operations.are.createRoutine({
      name: 'Multi-Step DAG Routine',
      createdBy: 'operator.ops-test',
      trigger: { kind: 'manual_sequence' },
      stopConditions: { maxExecutions: 2, maxConsecutiveFailures: 2 },
      steps: [
        {
          stepId: 'step_2_attest',
          dependsOnStepIds: ['step_1_env'],
          compileRequest: { operationKey: 'op.security.verify_sdim_identity' },
        },
        {
          stepId: 'step_1_env',
          compileRequest: { operationKey: 'op.host.inspect_telemetry' },
        },
      ],
      autoApproveStandard: true,
    });

    const run1 = await platform.operations.are.triggerRoutineRun(dagRoutine.routineId, 'dag_run_1');
    assert.equal(run1.status, 'succeeded');
    assert.equal(run1.stepResults[0]!.stepId, 'step_1_env');
    assert.equal(run1.stepResults[1]!.stepId, 'step_2_attest');

    const run2 = await platform.operations.are.triggerRoutineRun(dagRoutine.routineId, 'dag_run_2');
    assert.equal(run2.status, 'succeeded');
    const updated = platform.operations.are.getRoutine(dagRoutine.routineId)!;
    assert.equal(updated.state, 'completed_stop_condition');
    assert.equal(updated.totalRuns, 2);
  });

  it('13. Operating windows, event-triggered routines, and conditional triggers enforce exact scheduling rules', async () => {
    const winRoutine = await platform.operations.are.createRoutine({
      name: 'Business Hours Telemetry',
      createdBy: 'operator.ops-test',
      trigger: { kind: 'manual_sequence' },
      operatingWindow: { startHourUtc: 9, endHourUtc: 17 },
      steps: [{ stepId: 's1', compileRequest: { operationKey: 'op.host.inspect_telemetry' } }],
      autoApproveStandard: true,
    });

    const outsideRes = await platform.operations.are.triggerRoutineRun(
      winRoutine.routineId,
      'outside_window',
      new Date('2026-06-10T03:30:00.000Z')
    );
    assert.equal(outsideRes.status, 'skipped_window');

    const insideRes = await platform.operations.are.triggerRoutineRun(
      winRoutine.routineId,
      'inside_window',
      new Date('2026-06-10T11:30:00.000Z')
    );
    assert.equal(insideRes.status, 'succeeded');

    const evtRoutine = await platform.operations.are.createRoutine({
      name: 'On Link Degraded Attestation',
      createdBy: 'operator.ops-test',
      trigger: { kind: 'event_triggered', eventTopic: 'network.link.degraded' },
      steps: [{ stepId: 's1', compileRequest: { operationKey: 'op.network.inspect_interfaces' } }],
      autoApproveStandard: true,
    });
    const emitted = await platform.operations.are.emitEvent('network.link.degraded', { iface: 'eth0' });
    assert.equal(emitted.triggeredRuns.length, 1);
    assert.equal(emitted.triggeredRuns[0]!.routineId, evtRoutine.routineId);
    assert.equal(emitted.triggeredRuns[0]!.status, 'succeeded');

    const condRoutine = await platform.operations.are.createRoutine({
      name: 'High Contention Watchdog',
      createdBy: 'operator.ops-test',
      trigger: {
        kind: 'conditional_trigger',
        condition: { metric: 'contended_resources_gte', threshold: 99 },
      },
      steps: [{ stepId: 's1', compileRequest: { operationKey: 'op.host.inspect_telemetry' } }],
      autoApproveStandard: true,
    });
    const condRun = await platform.operations.are.triggerRoutineRun(condRoutine.routineId, 'cond_eval');
    assert.equal(condRun.status, 'skipped_condition');
  });

  it('14. Retry policy executes bounded attempts and failure-threshold halts routine automatically', async () => {
    const failingRoutine = await platform.operations.are.createRoutine({
      name: 'Failing Hardware Routine',
      createdBy: 'operator.ops-test',
      trigger: { kind: 'manual_sequence' },
      retryPolicy: { maxRetries: 1, backoffMs: 10, backoffMultiplier: 2 },
      stopConditions: { maxConsecutiveFailures: 2 },
      steps: [
        {
          stepId: 's1',
          compileRequest: {
            operationKey: 'op.mobile.inspect_knox_posture',
            preferredManufacturerId: 'samsung',
          },
        },
      ],
      autoApproveStandard: false,
    });
    assert.equal(failingRoutine.state, 'pending_approval');
    await platform.operations.are.approveRoutine(failingRoutine.routineId, 'operator.ops-test');

    const fail1 = await platform.operations.are.triggerRoutineRun(failingRoutine.routineId, 'fail_1');
    assert.equal(fail1.status, 'failed');
    assert.equal(fail1.stepResults[0]!.attempts, 2);
    assert.equal(platform.operations.are.getRoutine(failingRoutine.routineId)!.state, 'active');

    const fail2 = await platform.operations.are.triggerRoutineRun(failingRoutine.routineId, 'fail_2');
    assert.equal(fail2.status, 'failed');
    assert.equal(
      platform.operations.are.getRoutine(failingRoutine.routineId)!.state,
      'halted_failure_threshold'
    );
  });

  it('15. Interrupt-driven revocation via SecurityEngine AND DACP ARR immediately terminates active routines & reclaims URAL leases', async () => {
    const actorSystemId = 'sys.auto.worker-rev';
    await platform.security.registerIdentity(actorSystemId, 'Autonomous Worker', 'local_host', 'verified');
    const permReq = await platform.security.requestPermission({
      subjectSystemId: actorSystemId,
      targetSystemId: 'sys.sdk.text-processor-01',
      capabilityId: 'cap.text.normalize',
      requestedScopes: ['data:transform'],
      justification: 'Worker routine grant',
      requestedBy: 'operator.ops-test',
    });
    const approvedGrant = await platform.security.approvePermissionRequest(permReq.requestId, 'operator.ops-test');

    const secRoutine = await platform.operations.are.createRoutine({
      name: 'Worker Grant-Bound Routine',
      createdBy: 'operator.ops-test',
      authorizedActorId: actorSystemId,
      trigger: { kind: 'scheduled_interval', intervalSeconds: 300 },
      steps: [{ stepId: 's1', compileRequest: { operationKey: 'op.host.inspect_telemetry' } }],
      autoApproveStandard: true,
    });
    assert.equal(secRoutine.state, 'active');

    const workerLease = await platform.arbitrator.requestLease({
      resourceKey: 'custom:worker:lock',
      ownerSystemId: platform.nodeIdentity.getNodeId(),
      requesterSystemId: actorSystemId,
      holderNodeId: platform.nodeIdentity.getNodeId(),
      mode: 'exclusive',
      priority: 60,
      ttlSeconds: 300,
      purpose: 'Active worker lease',
    });
    assert.equal(workerLease.granted, true);

    await platform.security.revokeGrant(approvedGrant.grant.grantId, 'operator.ops-test', 'Compromised worker');
    assert.equal(platform.operations.are.getRoutine(secRoutine.routineId)!.state, 'revoked_terminated');
    assert.equal(
      platform.arbitrator.listLeases(false).some((l) => l.leaseId === workerLease.lease!.leaseId),
      false
    );

    const dacpActor = createDacpKeyPair('auto-actor');
    const dacpRoutine = await platform.operations.are.createRoutine({
      name: 'DACP-Bound Routine',
      createdBy: 'operator.ops-test',
      authorizedActorId: dacpActor.publicKeyId,
      trigger: { kind: 'manual_sequence' },
      steps: [{ stepId: 's1', compileRequest: { operationKey: 'op.host.inspect_telemetry' } }],
      autoApproveStandard: true,
    });
    assert.equal(dacpRoutine.state, 'active');

    const head = platform.dacp.getLedgerHead();
    const arr = createSignedArr(platform.dacp.identity, {
      revokedPublicKeyId: dacpActor.publicKeyId,
      authorityScopeBitmask: DACP_SCOPE.GLOBAL_IDENTITY,
      sequenceNumber: head.sequenceNumber + 1,
      previousHashHex: head.checkpointHashHex,
      reasonCode: 0x0501,
    });
    const arrResult = await platform.dacp.applyRevocationRecord(arr);
    assert.equal(arrResult.accepted, true);
    assert.equal(platform.operations.are.getRoutine(dacpRoutine.routineId)!.state, 'revoked_terminated');
  });

  it('16. Device disconnection pauses bound routines and reconnection requires full UDCR + UOIC revalidation before resuming', async () => {
    const dev = await platform.udcr.ingestDiscoveredDevice({
      deviceId: 'dev.siemens.plc-line1',
      displayName: 'Siemens S7-1500 Line 1',
      discoverySource: 'lan_industrial_probe',
      manufacturerHint: 'Siemens',
      modelHint: 'S7-1516-3 PN/DP',
      interfaces: ['lan_ip'],
      supportedProtocols: ['modbus_tcp'],
      capabilities: ['cap.industrial.plc.read'],
    });
    await platform.udcr.advanceVerificationStage({
      deviceId: dev.deviceId,
      stage: 'identified',
      method: 'modbus_id',
      detail: 'Identified Siemens S7-1500 controller',
    });
    await platform.udcr.advanceVerificationStage({
      deviceId: dev.deviceId,
      stage: 'permitted',
      method: 'operator_grant',
      detail: 'Authorized industrial telemetry scope',
    });
    await platform.udcr.advanceVerificationStage({
      deviceId: dev.deviceId,
      stage: 'connected',
      method: 'tcp_probe',
      detail: 'Connected over Ethernet LAN',
    });
    await platform.udcr.advanceVerificationStage({
      deviceId: dev.deviceId,
      stage: 'operational',
      method: 'live_readback',
      detail: 'Verified test PLC session',
    });

    const plcRoutine = await platform.operations.are.createRoutine({
      name: 'PLC Periodic Register Poll',
      createdBy: 'operator.ops-test',
      boundDeviceIds: [dev.deviceId],
      trigger: { kind: 'manual_sequence' },
      steps: [
        {
          stepId: 'poll_plc',
          compileRequest: {
            operationKey: 'op.industrial.read_plc_registers',
            preferredManufacturerId: 'siemens',
            targetDeviceId: dev.deviceId,
            parameters: { unitId: 1, startAddress: 0, quantity: 2 },
          },
        },
      ],
      autoApproveStandard: false,
    });
    assert.equal(plcRoutine.state, 'pending_approval');
    await platform.operations.are.approveRoutine(plcRoutine.routineId, 'operator.ops-test');
    assert.equal(platform.operations.are.getRoutine(plcRoutine.routineId)!.state, 'active');

    const disc = await platform.handleDeviceDisconnect(dev.deviceId, 'Ethernet cable unplugged');
    assert.ok(disc.pausedRoutineIds.includes(plcRoutine.routineId));
    assert.equal(platform.operations.are.getRoutine(plcRoutine.routineId)!.state, 'paused_device_disconnected');

    const failedReconnect = await platform.operations.are.handleDeviceReconnect(dev.deviceId);
    assert.equal(failedReconnect.revalidated, false);
    assert.ok(failedReconnect.blockedRoutineIds.includes(plcRoutine.routineId));
    assert.equal(platform.operations.are.getRoutine(plcRoutine.routineId)!.state, 'paused_device_disconnected');

    await platform.udcr.advanceVerificationStage({
      deviceId: dev.deviceId,
      stage: 'connected',
      method: 'tcp_reconnect',
      detail: 'Reconnected Ethernet LAN session',
    });
    await platform.udcr.advanceVerificationStage({
      deviceId: dev.deviceId,
      stage: 'operational',
      method: 'live_readback',
      detail: 'Post-reconnect identity and capability verification passed',
    });
    const okReconnect = await platform.operations.are.handleDeviceReconnect(dev.deviceId);
    assert.equal(okReconnect.revalidated, true);
    assert.ok(okReconnect.resumedRoutineIds.includes(plcRoutine.routineId));
    assert.equal(platform.operations.are.getRoutine(plcRoutine.routineId)!.state, 'active');
  });

  it('17. Persistent state recovery restores routines and execution history across full SoSCPlatform restart', async () => {
    const persisted = await platform.operations.are.createRoutine({
      name: 'Restart-Durable Telemetry Routine',
      createdBy: 'operator.ops-test',
      trigger: { kind: 'manual_sequence' },
      steps: [{ stepId: 's1', compileRequest: { operationKey: 'op.host.inspect_telemetry' } }],
      autoApproveStandard: true,
    });
    await platform.operations.are.triggerRoutineRun(persisted.routineId, 'before_restart');

    const restarted = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(dataDir),
      workspaceRoot: workspaceDir,
    });
    await restarted.initialize();
    try {
      const recovered = restarted.operations.are.getRoutine(persisted.routineId);
      assert.ok(recovered, 'Routine should persist across full restart');
      assert.equal(recovered.name, 'Restart-Durable Telemetry Routine');
      assert.equal(recovered.totalRuns, 1);
      const recoveredHistory = restarted.operations.are.listHistory(persisted.routineId);
      assert.equal(recoveredHistory.length, 1);
      assert.equal(recoveredHistory[0]!.status, 'succeeded');
    } finally {
      await restarted.close();
    }
  });

  it('18. REST API enforces operator authentication on mutating /api/v1/operations/* routes and executes full workflow', async () => {
    const overviewRes = await fetch(`${baseUrl}/operations/overview`);
    assert.equal(overviewRes.status, 200);
    const overviewJson = (await overviewRes.json()) as any;
    assert.ok(overviewJson.summary.genericOperationsCount >= 10);

    const unauthRes = await fetch(`${baseUrl}/operations/compile`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ intentText: 'inspect host telemetry' }),
    });
    assert.equal(unauthRes.status, 401);

    const compileRes = await fetch(`${baseUrl}/operations/compile`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${operatorToken}`,
      },
      body: JSON.stringify({ intentText: 'inspect host telemetry' }),
    });
    assert.equal(compileRes.status, 200);
    const compiled = (await compileRes.json()) as any;
    assert.equal(compiled.irVersion, UOIC_IR_VERSION);
    assert.equal(compiled.executable, true);

    const execRes = await fetch(`${baseUrl}/operations/execute-single`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${operatorToken}`,
      },
      body: JSON.stringify({ operationKey: 'op.security.verify_sdim_identity' }),
    });
    assert.equal(execRes.status, 200);
    const execJson = (await execRes.json()) as any;
    assert.equal(execJson.execution.succeeded, true);

    const createRes = await fetch(`${baseUrl}/operations/routines`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${operatorToken}`,
      },
      body: JSON.stringify({
        name: 'API Lifecycle Routine',
        trigger: { kind: 'manual_sequence' },
        autoApproveStandard: true,
        steps: [{ stepId: 's1', compileRequest: { operationKey: 'op.host.inspect_telemetry' } }],
      }),
    });
    assert.equal(createRes.status, 201);
    const created = (await createRes.json()) as any;

    const runRes = await fetch(`${baseUrl}/operations/routines/${created.routineId}/run`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${operatorToken}`,
      },
      body: '{}',
    });
    assert.equal(runRes.status, 200);
    const runJson = (await runRes.json()) as any;
    assert.equal(runJson.status, 'succeeded');

    const revokeRes = await fetch(`${baseUrl}/operations/routines/${created.routineId}/revoke`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${operatorToken}`,
      },
      body: JSON.stringify({ reason: 'API test revocation' }),
    });
    assert.equal(revokeRes.status, 200);
    const revokedJson = (await revokeRes.json()) as any;
    assert.equal(revokedJson.state, 'revoked_terminated');
  });

  it('19. Mutating USIC archive operation obeys explicit operator approval gate before modifying disk', async () => {
    const inboxConn = new WorkspaceInboxConnector(path.join(workspaceDir, 'inbox'));
    await platform.onboardConnector(inboxConn, true);
    const req = await platform.security.requestPermission({
      subjectSystemId: 'sosc.orchestrator.core',
      targetSystemId: 'sys.storage.workspace-inbox',
      capabilityId: 'cap.workspace.file.receive',
      requestedScopes: ['inbox:file:write'],
      justification: 'Test explicit approval enforcement for mutating archive write',
      requestedBy: 'operator.ops-test',
    });
    await platform.security.approvePermissionRequest(req.requestId, 'operator.ops-test');

    // Mode A without explicitApprovalGranted -> returns awaiting_approval (does NOT mutate disk)
    const awaiting = await platform.operations.are.executeSingleAction(
      {
        operationKey: 'op.storage.archive_artifact',
        parameters: { filename: 'ops-check.txt', content: 'Verified export' },
        actorId: 'operator.ops-test',
      },
      { explicitApprovalGranted: false }
    );
    assert.equal(awaiting.execution.status, 'awaiting_approval');
    assert.equal(awaiting.execution.succeeded, false);

    // With explicitApprovalGranted -> succeeds and verifies digest
    const approved = await platform.operations.are.executeSingleAction(
      {
        operationKey: 'op.storage.archive_artifact',
        parameters: { filename: 'ops-check.txt', content: 'Verified export' },
        actorId: 'operator.ops-test',
      },
      { explicitApprovalGranted: true, approvedBy: 'operator.ops-test' }
    );
    assert.equal(approved.execution.succeeded, true);
    assert.equal(approved.execution.status, 'completed');
    assert.equal(approved.execution.verification.verified, true);
  });
});
