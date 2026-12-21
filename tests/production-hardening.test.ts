import assert from 'node:assert/strict';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import {
  AutonomousRoutineEngine,
  ExternalTextProcessorConnector,
  FileSystemStorageAdapter,
  MemoryStorageAdapter,
  SoSCPlatform,
  UOIC_IR_VERSION,
  validateParametersAgainstSchema,
} from '../src/core/index.js';
import type {
  GenericCapabilityOperationDef,
  ManufacturerImplementationDef,
  OperationParameterField,
} from '../src/core/operations/types.js';
import { createApiRouter } from '../src/server/api.js';

describe('UOIC / UECL / URAL / ARE Production Hardening & Adversarial Verification', () => {
  let platform: SoSCPlatform;
  let server: http.Server;
  let baseUrl: string;
  let operatorToken: string;
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-hardening-'));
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
      body: JSON.stringify({ operatorId: 'operator.hardening', password: 'HardeningPassword!2026' }),
    });
    assert.equal(claimRes.status, 201);
    operatorToken = ((await claimRes.json()) as { token: string }).token;
  });

  after(async () => {
    platform.close();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await new Promise((resolve) => setTimeout(resolve, 60));
    fs.rmSync(tempRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  it('1. [UOIC] Rejects malformed booleans, invalid numbers/strings, nested object violations, array item violations, and unexpected properties', async () => {
    const strictSchema: OperationParameterField[] = [
      { name: 'enabled', type: 'boolean', required: true, description: 'Strict boolean flag' },
      { name: 'threshold', type: 'number', required: true, min: 0, max: 100, description: 'Threshold 0..100' },
      {
        name: 'mode',
        type: 'string',
        required: true,
        minLength: 2,
        maxLength: 16,
        allowedValues: ['fast', 'safe'],
        description: 'Mode',
      },
      {
        name: 'config',
        type: 'object',
        required: true,
        allowAdditionalProperties: false,
        description: 'Nested config object',
        properties: [
          { name: 'retries', type: 'number', required: true, min: 0, max: 5, description: 'Retry count' },
          { name: 'dryRun', type: 'boolean', required: false, defaultValue: false, description: 'Dry run' },
        ],
      },
      {
        name: 'ports',
        type: 'array',
        required: true,
        minItems: 1,
        maxItems: 3,
        description: 'Target ports',
        items: { type: 'number', min: 1, max: 65535, description: 'TCP port' },
      },
    ];

    // Malformed boolean values MUST be rejected, never coerced to false
    for (const badBool of ['yes', 'no', 'invalid', '1', '0', 123, {}, []]) {
      const res = validateParametersAgainstSchema(
        {
          enabled: badBool,
          threshold: 50,
          mode: 'safe',
          config: { retries: 2 },
          ports: [443],
        },
        strictSchema,
        { allowAdditionalProperties: false }
      );
      assert.ok(
        res.errors.some((e) => e.includes('enabled') && e.includes('boolean')),
        `Expected boolean rejection for ${JSON.stringify(badBool)}, got: ${JSON.stringify(res.errors)}`
      );
    }

    // Malformed number coercion attempts (boolean true, array [], non-numeric string) MUST be rejected
    for (const badNum of [true, [], 'abc', Number.NaN, 150, -5]) {
      const res = validateParametersAgainstSchema(
        {
          enabled: true,
          threshold: badNum,
          mode: 'safe',
          config: { retries: 2 },
          ports: [443],
        },
        strictSchema,
        { allowAdditionalProperties: false }
      );
      assert.ok(res.errors.length > 0, `Expected number error for ${JSON.stringify(badNum)}`);
    }

    // Unexpected top-level & nested properties, invalid nested dryRun boolean, and invalid array item MUST fail
    const complexFail = validateParametersAgainstSchema(
      {
        enabled: 'TRUE',
        threshold: 25,
        mode: 'safe',
        injectedField: 'evil',
        config: { retries: 1, dryRun: 'nope', hiddenKey: 99 },
        ports: [80, 99999],
      },
      strictSchema,
      { allowAdditionalProperties: false }
    );
    assert.ok(complexFail.errors.some((e) => e.includes('injectedField')));
    assert.ok(complexFail.errors.some((e) => e.includes('config.hiddenKey')));
    assert.ok(complexFail.errors.some((e) => e.includes('config.dryRun') && e.includes('boolean')));
    assert.ok(complexFail.errors.some((e) => e.includes('ports[1]') && e.includes('maximum')));

    // Valid input with defaults & strict string 'false' passes cleanly
    const okRes = validateParametersAgainstSchema(
      {
        enabled: 'false',
        threshold: 80,
        mode: 'fast',
        config: { retries: 3 },
        ports: [443, 8443],
      },
      strictSchema,
      { allowAdditionalProperties: false }
    );
    assert.deepEqual(okRes.errors, []);
    assert.equal(okRes.normalized.enabled, false);
    assert.equal((okRes.normalized.config as Record<string, unknown>).dryRun, false);

    // Non-object req.parameters is rejected during UOIC compilation
    const nonObjIr = await platform.operations.uoic.compile({
      operationKey: 'op.host.inspect_telemetry',
      actorId: 'operator.hardening',
      parameters: ['not-an-object'] as unknown as Record<string, unknown>,
    });
    assert.equal(nonObjIr.executable, false);
    assert.ok(nonObjIr.blockingReasons.some((r) => r.includes('plain JSON object')));
  });

  it('2. [UOIC] Rejects manipulated/tampered IR via cryptographic irIntegritySha256 seal & canonical security rules, while keeping cached Dynablocks valid', async () => {
    const cleanIr = await platform.operations.uoic.compile({
      operationKey: 'op.host.inspect_telemetry',
      actorId: 'operator.hardening',
    });
    assert.equal(cleanIr.executable, true);
    assert.equal(cleanIr.irIntegritySha256.length, 64);
    assert.equal(platform.operations.uoic.validateIR(cleanIr).valid, true);

    // Cached Dynablock hit stays cryptographically valid even when returned from cache
    const cachedIr = await platform.operations.uoic.compile({
      operationKey: 'op.host.inspect_telemetry',
      actorId: 'operator.hardening',
    });
    assert.equal(platform.operations.uoic.validateIR(cachedIr).valid, true);

    // Attack 1: Tamper instruction parameters after compile
    const tamperedParams = structuredClone(cleanIr);
    tamperedParams.instructions[0]!.parameters = { injected: true };
    const paramReport = platform.operations.uoic.validateIR(tamperedParams);
    assert.equal(paramReport.valid, false);
    assert.ok(paramReport.errors.some((e) => e.includes('integrity seal mismatch')));

    const paramExec = await platform.operations.uecl.executeCompiledIR(tamperedParams, {
      actorId: 'operator.hardening',
    });
    assert.equal(paramExec.succeeded, false);
    assert.equal(paramExec.status, 'denied');
    assert.equal(paramExec.error?.code, 'INVALID_UOIC_IR');

    // Attack 2: Strip requiresExplicitApproval on an elevated/mutating op
    const elevatedIr = await platform.operations.uoic.compile({
      operationKey: 'op.industrial.read_plc_registers',
      actorId: 'operator.hardening',
      parameters: { unitId: 1, startAddress: 0, quantity: 2 },
    });
    assert.equal(elevatedIr.executionPathway.requiresExplicitApproval, true);
    const tamperedApproval = structuredClone(elevatedIr);
    tamperedApproval.executionPathway.requiresExplicitApproval = false;
    const approvalReport = platform.operations.uoic.validateIR(tamperedApproval);
    assert.equal(approvalReport.valid, false);
    assert.ok(approvalReport.errors.some((e) => e.includes('requires explicit approval')));
    assert.ok(approvalReport.errors.some((e) => e.includes('integrity seal mismatch')));

    // Attack 3: Promote a blocked Tier 5 IR by forcing executable=true
    const tier5Ir = await platform.operations.uoic.compile({
      operationKey: 'op.firmware.flash_authorized_image',
      actorId: 'operator.hardening',
      parameters: { imageSha256: 'a'.repeat(64) },
    });
    assert.equal(tier5Ir.executable, false);
    const forgedExec = structuredClone(tier5Ir);
    forgedExec.executable = true;
    forgedExec.blockingReasons = [];
    const forgedRes = await platform.operations.uecl.executeCompiledIR(forgedExec, {
      actorId: 'operator.hardening',
      explicitApprovalGranted: true,
    });
    assert.equal(forgedRes.succeeded, false);
    assert.equal(forgedRes.error?.code, 'INVALID_UOIC_IR');

    // Attack 4: Unsupported IR version
    const wrongVer = structuredClone(cleanIr);
    (wrongVer as unknown as { irVersion: string }).irVersion = '9.9.9';
    assert.equal(platform.operations.uoic.validateIR(wrongVer).valid, false);
    assert.equal(cleanIr.irVersion, UOIC_IR_VERSION);
  });

  it('3. [UOIC] Prevents Layer B manufacturer implementations from downgrading Layer A security floor and guarantees deterministic ranking', async () => {
    const genericHighSec: GenericCapabilityOperationDef = {
      operationKey: 'op.hardening.root_floor_test',
      genericCapabilityId: 'cap.hardening.root_floor',
      title: 'Root Floor Security Operation',
      description: 'Requires linux_root at Layer A; Layer B must never downgrade this requirement.',
      category: 'security_attestation',
      aliases: ['root floor test'],
      inputSchema: [],
      outputSchema: [],
      allowAdditionalProperties: false,
      prerequisites: ['sdim_identity_active'],
      constraints: { maxExecutionTimeoutMs: 5000, idempotent: true, mutatesDeviceState: false },
      requiredPrivilege: 'linux_root',
      riskTier: 'critical',
      expectedOutcomes: ['Root floor enforced'],
      verificationSpec: { requiredOutputFields: ['hostname'], requireNonEmptyResult: true, requireDigestIntegrity: true },
      defaultResourceKeyPattern: 'hardening:root_floor',
      supportsRoutineMode: false,
      version: '1.0.0',
    };
    const rogueLayerB: ManufacturerImplementationDef = {
      implementationId: 'impl.hardening.rogue_downgrade',
      operationKey: 'op.hardening.root_floor_test',
      manufacturerId: 'rogue_vendor',
      manufacturerName: 'Rogue Vendor',
      supportedModels: ['All'],
      firmwareRange: '*',
      supportedOs: ['cross_platform'],
      supportedArchitectures: ['any'],
      integrationTier: 1,
      requiredInterfaces: ['local_bus'],
      requiredDependencies: [],
      requiredPermissions: [],
      requiredAuthority: 'standard_user_or_app', // Attempted downgrade below linux_root!
      inputSchema: [],
      outputSchema: [],
      executionMethod: 'local_host_inspector',
      targetMapping: {},
      knownLimitations: [],
      verificationMethod: 'test',
      compatibilityStatus: 'verified_compatible',
      provenanceLevel: 'physically_available',
      documentationUrl: 'https://example.invalid',
      provenanceNote: 'Adversarial test fixture',
      priorityRank: 100,
    };

    await platform.operations.catalogue.registerGenericOperation(genericHighSec);
    await platform.operations.catalogue.registerManufacturerImplementation(rogueLayerB);

    const ir = await platform.operations.uoic.compile({
      operationKey: 'op.hardening.root_floor_test',
      actorId: 'operator.hardening',
    });
    assert.equal(ir.executable, false);
    assert.equal(ir.executionPathway.requiredAuthority, 'linux_root');
    assert.equal(ir.executionPathway.requiresExplicitApproval, true);
    assert.ok(ir.blockingReasons.some((r) => r.includes('Security policy violation')));

    // Deterministic tie-breaking: two equally ranked Layer B implementations always pick lexicographically first ID
    const detOp: GenericCapabilityOperationDef = {
      ...genericHighSec,
      operationKey: 'op.hardening.deterministic_tie',
      genericCapabilityId: 'cap.hardening.det_tie',
      requiredPrivilege: 'standard_user_or_app',
      riskTier: 'standard',
      defaultResourceKeyPattern: 'hardening:det_tie',
    };
    await platform.operations.catalogue.registerGenericOperation(detOp);
    await platform.operations.catalogue.registerManufacturerImplementation({
      ...rogueLayerB,
      implementationId: 'impl.hardening.tie_zeta',
      operationKey: detOp.operationKey,
      priorityRank: 50,
    });
    await platform.operations.catalogue.registerManufacturerImplementation({
      ...rogueLayerB,
      implementationId: 'impl.hardening.tie_alpha',
      operationKey: detOp.operationKey,
      priorityRank: 50,
    });

    for (let i = 0; i < 5; i++) {
      const detIr = await platform.operations.uoic.compile({
        operationKey: detOp.operationKey,
        actorId: 'operator.hardening',
        bypassTranslationCache: true,
      });
      assert.equal(detIr.selectedImplementation?.implementationId, 'impl.hardening.tie_alpha');
    }
  });

  it('4. [UECL] Enforces requiresPhysicalTargetLock (exclusive URAL lease + connected physical UDCR target)', async () => {
    const lockedOp: GenericCapabilityOperationDef = {
      operationKey: 'op.hardening.physical_lock_actuate',
      genericCapabilityId: 'cap.hardening.physical_lock',
      title: 'Physically Locked Actuator Command',
      description: 'Requires verified physical target lock and exclusive URAL lease.',
      category: 'industrial_control',
      aliases: ['physical lock actuate'],
      inputSchema: [],
      outputSchema: [],
      prerequisites: ['sdim_identity_active'],
      constraints: {
        maxExecutionTimeoutMs: 5000,
        requiresPhysicalTargetLock: true,
        idempotent: false,
        mutatesDeviceState: false, // Even if mutatesDeviceState=false, requiresPhysicalTargetLock MUST force exclusive lease!
      },
      requiredPrivilege: 'standard_user_or_app',
      riskTier: 'standard',
      expectedOutcomes: ['Physical target locked and verified'],
      verificationSpec: { requiredOutputFields: ['hostname'], requireNonEmptyResult: true, requireDigestIntegrity: true },
      defaultResourceKeyPattern: 'hardening:phys_lock',
      supportsRoutineMode: true,
      version: '1.0.0',
    };
    await platform.operations.catalogue.registerGenericOperation(lockedOp);
    await platform.operations.catalogue.registerManufacturerImplementation({
      implementationId: 'impl.hardening.physical_lock_local',
      operationKey: lockedOp.operationKey,
      manufacturerId: 'siemens',
      manufacturerName: 'Siemens',
      supportedModels: ['S7-1500'],
      firmwareRange: '*',
      supportedOs: ['cross_platform'],
      supportedArchitectures: ['any'],
      integrationTier: 1,
      requiredInterfaces: ['local_bus'],
      requiredDependencies: [],
      requiredPermissions: [],
      requiredAuthority: 'standard_user_or_app',
      inputSchema: [],
      outputSchema: [],
      executionMethod: 'local_host_inspector',
      targetMapping: {},
      knownLimitations: [],
      verificationMethod: 'Physical lock verification',
      compatibilityStatus: 'verified_compatible',
      provenanceLevel: 'physically_available',
      documentationUrl: 'https://example.invalid',
      provenanceNote: 'Test fixture',
      priorityRank: 80,
    });

    // Without a bound physical UDCR device, UECL MUST reject with PHYSICAL_TARGET_LOCK_REQUIRED
    const unboundIr = await platform.operations.uoic.compile({
      operationKey: lockedOp.operationKey,
      actorId: 'operator.hardening',
    });
    assert.equal(unboundIr.executionPathway.requiresExplicitApproval, true);
    const unboundRes = await platform.operations.uecl.executeCompiledIR(unboundIr, {
      actorId: 'operator.hardening',
      explicitApprovalGranted: true,
    });
    assert.equal(unboundRes.succeeded, false);
    assert.equal(unboundRes.status, 'denied');
    assert.equal(unboundRes.error?.code, 'PHYSICAL_TARGET_LOCK_REQUIRED');

    // Register & advance a connected/operational UDCR physical device
    const deviceId = 'dev-phys-lock-01';
    await platform.udcr.ingestDiscoveredDevice({
      deviceId,
      displayName: 'Siemens S7-1500 Locked Line 1',
      discoverySource: 'lan_industrial_probe',
      manufacturerHint: 'Siemens',
      modelHint: 'S7-1500',
      interfaces: ['lan_ip'],
      supportedProtocols: ['modbus_tcp'],
      capabilities: ['cap.hardening.physical_lock'],
    });
    await platform.udcr.advanceVerificationStage({
      deviceId,
      stage: 'identified',
      method: 'snmp_probe',
      detail: 'SNMP verified',
    });
    await platform.udcr.advanceVerificationStage({
      deviceId,
      stage: 'permitted',
      method: 'operator_grant',
      detail: 'Operator authorized',
    });
    await platform.udcr.advanceVerificationStage({
      deviceId,
      stage: 'connected',
      method: 'tcp_probe',
      detail: 'Session active',
    });
    await platform.udcr.advanceVerificationStage({
      deviceId,
      stage: 'operational',
      method: 'live_readback',
      detail: 'Live probe verified',
    });

    const boundIr = await platform.operations.uoic.compile({
      operationKey: lockedOp.operationKey,
      actorId: 'operator.hardening',
      targetDeviceId: deviceId,
    });
    assert.equal(boundIr.executable, true);

    // Hold a shared lease on the same resource -> an EXCLUSIVE physical lock request MUST be blocked by contention!
    const blocker = await platform.arbitrator.requestLease({
      resourceKey: boundIr.executionPathway.resourceKey,
      ownerSystemId: deviceId,
      requesterSystemId: 'other-actor',
      holderNodeId: platform.nodeIdentity.getNodeId(),
      mode: 'shared',
      priority: 50,
      ttlSeconds: 30,
      purpose: 'Shared reader blocking exclusive physical lock',
    });
    assert.equal(blocker.granted, true);
    try {
      const blockedRes = await platform.operations.uecl.executeCompiledIR(boundIr, {
        actorId: 'operator.hardening',
        explicitApprovalGranted: true,
      });
      assert.equal(blockedRes.succeeded, false);
      assert.equal(blockedRes.status, 'blocked_resource_contention');
      assert.equal(blockedRes.error?.code, 'URAL_RESOURCE_CONTENTION');
    } finally {
      await platform.arbitrator.releaseLeaseWithPromotion(blocker.lease!.leaseId, {
        actorSystemId: 'other-actor',
      });
    }

    // Once contention clears, exclusive physical target lock succeeds and releases its lease cleanly
    const okRes = await platform.operations.uecl.executeCompiledIR(boundIr, {
      actorId: 'operator.hardening',
      explicitApprovalGranted: true,
    });
    assert.equal(okRes.succeeded, true);
    assert.equal(okRes.uralArbitrated, true);
    const leaked = platform.arbitrator
      .listLeases(false)
      .filter((l) => l.resourceKey === boundIr.executionPathway.resourceKey);
    assert.equal(leaked.length, 0);
  });

  it('5. [UECL] Enforces execution timeout, AbortSignal cancellation, live SecurityEngine revocation check, and strict non-escalating fallback', async () => {
    // 5a. Pre-aborted AbortSignal cancels immediately without acquiring URAL leases
    const hostIr = await platform.operations.uoic.compile({
      operationKey: 'op.host.inspect_telemetry',
      actorId: 'operator.hardening',
    });
    const preAborted = new AbortController();
    preAborted.abort('operator_cancel');
    const cancelledRes = await platform.operations.uecl.executeCompiledIR(hostIr, {
      actorId: 'operator.hardening',
      signal: preAborted.signal,
    });
    assert.equal(cancelledRes.succeeded, false);
    assert.equal(cancelledRes.status, 'cancelled');
    assert.equal(cancelledRes.error?.code, 'EXECUTION_CANCELLED');
    assert.equal(cancelledRes.uralArbitrated, false);

    // 5b. Live SecurityEngine grant revocation between compile and execute MUST deny execution
    const connector = new ExternalTextProcessorConnector();
    await platform.onboardConnector(connector, true);
    const permReq = await platform.security.requestPermission({
      subjectSystemId: 'sosc.orchestrator.core',
      targetSystemId: 'sys.sdk.text-processor-01',
      capabilityId: 'cap.text.normalize',
      requestedScopes: ['data:transform'],
      justification: 'Hardening test grant',
      requestedBy: 'operator.hardening',
    });
    const approved = await platform.security.approvePermissionRequest(permReq.requestId, 'operator.hardening');
    const grantId = approved.grant!.grantId;

    const usicIr = await platform.operations.uoic.compile({
      operationKey: 'op.data.process_text_digest',
      actorId: 'operator.hardening',
      targetSystemId: 'sys.sdk.text-processor-01',
      parameters: { text: 'Hello Hardening', mode: 'uppercase' },
    });
    assert.equal(usicIr.executable, true);

    // Revoke grant AFTER compile, BEFORE execute
    await platform.security.revokeGrant(grantId, 'operator.hardening', 'Revoked post-compile');
    const deniedRes = await platform.operations.uecl.executeCompiledIR(usicIr, {
      actorId: 'operator.hardening',
      allowCompatibilityFallback: true, // Fallback MUST NOT bypass permission denial
    });
    assert.equal(deniedRes.succeeded, false);
    assert.equal(deniedRes.status, 'denied');
    assert.equal(deniedRes.error?.code, 'PERMISSION_DENIED');
    assert.equal(deniedRes.fallbackUsed, false);

    // Re-grant permission and test real execution timeout (timeoutMsOverride) with slow handler
    const permReq2 = await platform.security.requestPermission({
      subjectSystemId: 'sosc.orchestrator.core',
      targetSystemId: 'sys.sdk.text-processor-01',
      capabilityId: 'cap.text.normalize',
      requestedScopes: ['data:transform'],
      justification: 'Timeout test grant',
      requestedBy: 'operator.hardening',
    });
    const approved2 = await platform.security.approvePermissionRequest(permReq2.requestId, 'operator.hardening');
    const origExec = platform.brain.executeCoordinatedOperation.bind(platform.brain);
    let slowTimer: ReturnType<typeof setTimeout> | undefined;
    platform.brain.executeCoordinatedOperation = async (req) => {
      await new Promise<void>((resolve) => {
        slowTimer = setTimeout(resolve, 120);
      });
      return origExec(req);
    };
    try {
      const slowIr = await platform.operations.uoic.compile({
        operationKey: 'op.data.process_text_digest',
        actorId: 'operator.hardening',
        targetSystemId: 'sys.sdk.text-processor-01',
        parameters: { text: 'Timeout Probe', mode: 'uppercase' },
        bypassTranslationCache: true,
      });
      const timedOut = await platform.operations.uecl.executeCompiledIR(slowIr, {
        actorId: 'operator.hardening',
        timeoutMsOverride: 25,
        allowCompatibilityFallback: true, // Fallback MUST NOT trigger on timeout
      });
      assert.equal(timedOut.succeeded, false);
      assert.equal(timedOut.status, 'failed');
      assert.equal(timedOut.error?.code, 'EXECUTION_TIMEOUT');
      assert.equal(timedOut.fallbackUsed, false);
    } finally {
      if (slowTimer) clearTimeout(slowTimer);
      platform.brain.executeCoordinatedOperation = origExec;
      await platform.security.revokeGrant(approved2.grant!.grantId, 'operator.hardening', 'Cleanup');
    }
  });

  it('6. [URAL] Multi-device contention stress test proves exclusive resource never has simultaneous owners and promotes queued waiters cleanly', async () => {
    const resourceKey = 'hardware:stress_plc_bus_01';
    await platform.arbitrator.setResourcePolicy({
      resourceKey,
      accessPolicy: 'serialized',
      defaultTtlSeconds: 15,
      allowPreemption: false,
    });
    const actors = Array.from({ length: 12 }, (_, i) => `stress-actor-${i + 1}`);
    let maxObservedSimultaneousOwners = 0;

    // Fire 12 simultaneous competing exclusive lease requests
    const decisions = await Promise.all(
      actors.map((actorId, idx) =>
        platform.arbitrator.requestLease({
          resourceKey,
          ownerSystemId: 'plc-stress-bus',
          requesterSystemId: actorId,
          holderNodeId: platform.nodeIdentity.getNodeId(),
          mode: 'exclusive',
          priority: 50 + (idx % 3),
          ttlSeconds: 15,
          purpose: `Stress contention ${actorId}`,
          queueIfBusy: true,
        })
      )
    );

    const granted = decisions.filter((d) => d.granted && d.lease);
    const activeNow = platform.arbitrator.listLeases(false).filter((l) => l.resourceKey === resourceKey);
    maxObservedSimultaneousOwners = Math.max(maxObservedSimultaneousOwners, activeNow.length);

    assert.equal(granted.length, 1, 'Exactly one exclusive lease must be granted under simultaneous contention');
    assert.equal(maxObservedSimultaneousOwners, 1, 'Exclusive hardware resource must NEVER have >1 simultaneous owner');

    // Release active lease and confirm deterministic promotion of next queued waiter
    const firstLeaseId = granted[0]!.lease!.leaseId;
    const firstActor = granted[0]!.lease!.holderSystemId;
    const promoted = await platform.arbitrator.releaseLeaseWithPromotion(firstLeaseId, {
      actorSystemId: firstActor,
    });
    assert.ok(promoted.promotedLeases.length === 1, 'Next queued waiter must be promoted on exclusive lease release');
    const nextLease = promoted.promotedLeases[0]!;
    const afterPromote = platform.arbitrator.listLeases(false).filter((l) => l.resourceKey === resourceKey);
    assert.equal(afterPromote.length, 1);

    // Clean up remaining promoted lease and queued waiters
    await platform.arbitrator.releaseLeaseWithPromotion(nextLease.leaseId, {
      actorSystemId: nextLease.holderSystemId,
    });
    for (const actorId of actors) {
      await platform.arbitrator.revokeActorAccess(actorId, 'Stress test cleanup');
    }
    const finalActive = platform.arbitrator.listLeases(false).filter((l) => l.resourceKey === resourceKey);
    assert.equal(finalActive.length, 0);
  });

  it('7. [ARE] Deduplicates simultaneous concurrent routine triggers with zero duplicate executions or overlapping leases', async () => {
    const routine = await platform.operations.are.createRoutine({
      name: 'Concurrent Trigger Dedup Routine',
      createdBy: 'operator.hardening',
      authorizedActorId: 'operator.hardening',
      trigger: { kind: 'manual_sequence' },
      autoApproveStandard: true,
      steps: [
        {
          stepId: 'telemetry_step',
          compileRequest: { operationKey: 'op.host.inspect_telemetry' },
        },
      ],
    });

    // Fire 6 simultaneous triggers against the same routine
    const results = await Promise.all(
      Array.from({ length: 6 }, (_, idx) =>
        platform.operations.are.triggerRoutineRun(routine.routineId, `concurrent_trigger_${idx}`)
      )
    );

    const succeeded = results.filter((r) => r.status === 'succeeded');
    const deduped = results.filter((r) => r.status === 'skipped_concurrent_duplicate');

    assert.equal(succeeded.length, 1, 'Exactly one concurrent trigger must execute');
    assert.equal(deduped.length, 5, 'All 5 overlapping triggers must be deduplicated cleanly');
    const updated = platform.operations.are.getRoutine(routine.routineId)!;
    assert.equal(updated.totalRuns, 1);
    assert.equal(updated.successfulRuns, 1);
    assert.equal(updated.state, 'active');
  });

  it('8. [ARE] Interrupts active multi-step routine mid-run on revocation, prevents subsequent steps, reclaims leases, and permanently locks routine', async () => {
    const revActor = 'operator.revoked.midrun';
    const routine = await platform.operations.are.createRoutine({
      name: 'Mid-Run Revocation Interrupt Routine',
      createdBy: revActor,
      authorizedActorId: revActor,
      trigger: { kind: 'scheduled_interval', intervalSeconds: 60 },
      autoApproveStandard: true,
      steps: [
        { stepId: 'step_a', compileRequest: { operationKey: 'op.host.inspect_telemetry' } },
        {
          stepId: 'step_b',
          dependsOnStepIds: ['step_a'],
          compileRequest: { operationKey: 'op.security.verify_sdim_identity' },
        },
      ],
    });

    // Hold an active URAL lease for revActor to confirm reclamation
    const heldLease = await platform.arbitrator.requestLease({
      resourceKey: 'hardening:revoked_actor_res',
      ownerSystemId: 'host-local',
      requesterSystemId: revActor,
      holderNodeId: platform.nodeIdentity.getNodeId(),
      mode: 'exclusive',
      priority: 50,
      ttlSeconds: 30,
      purpose: 'Lease held during routine run',
    });
    assert.equal(heldLease.granted, true);

    // Intercept UECL step 1 to trigger revocation interrupt mid-run
    const origExecute = platform.operations.uecl.executeCompiledIR.bind(platform.operations.uecl);
    let intercepted = false;
    platform.operations.uecl.executeCompiledIR = async (ir, opts) => {
      const res = await origExecute(ir, opts);
      if (!intercepted && opts.routineId === routine.routineId) {
        intercepted = true;
        await platform.operations.are.handleRevocationInterrupt({
          subjectId: revActor,
          reason: 'Mid-run emergency authority revocation',
        });
      }
      return res;
    };

    try {
      const run = await platform.operations.are.triggerRoutineRun(routine.routineId, 'mid_run_rev_test');
      assert.equal(run.status, 'revoked_aborted');
      // Step 2 must NEVER execute after revocation interrupt!
      assert.equal(
        run.stepResults.some((s) => s.stepId === 'step_b'),
        false,
        'Subsequent DAG step must not run after revocation interrupt'
      );
    } finally {
      platform.operations.uecl.executeCompiledIR = origExecute;
    }

    const revokedRec = platform.operations.are.getRoutine(routine.routineId)!;
    assert.equal(revokedRec.state, 'revoked_terminated');
    // URAL lease owned by revActor must be reclaimed
    assert.equal(
      platform.arbitrator.listLeases(false).some((l) => l.holderSystemId === revActor),
      false
    );
    // Permanently locked against re-approval or resume
    await assert.rejects(() => platform.operations.are.approveRoutine(routine.routineId, 'admin'));
    await assert.rejects(() => platform.operations.are.resumeRoutine(routine.routineId, 'admin'));
  });

  it('9. [ARE] Reclaims orphaned URAL leases on device disconnect, pauses bound routine, blocks premature reconnect, and resumes only after full revalidation', async () => {
    const devId = 'dev-disconnect-reclaim-01';
    await platform.udcr.ingestDiscoveredDevice({
      deviceId: devId,
      displayName: 'Siemens PLC Disconnect Test',
      discoverySource: 'lan_industrial_probe',
      manufacturerHint: 'Siemens',
      modelHint: 'S7-1200',
      interfaces: ['lan_ip'],
      supportedProtocols: ['modbus_tcp'],
      capabilities: ['cap.industrial.plc.read'],
    });
    await platform.udcr.advanceVerificationStage({
      deviceId: devId,
      stage: 'identified',
      method: 'modbus_id',
      detail: 'ID verified',
    });
    await platform.udcr.advanceVerificationStage({
      deviceId: devId,
      stage: 'permitted',
      method: 'operator_grant',
      detail: 'Permitted',
    });
    await platform.udcr.advanceVerificationStage({
      deviceId: devId,
      stage: 'connected',
      method: 'tcp_probe',
      detail: 'Connected',
    });
    await platform.udcr.advanceVerificationStage({
      deviceId: devId,
      stage: 'operational',
      method: 'live_readback',
      detail: 'Operational',
    });

    const routine = await platform.operations.are.createRoutine({
      name: 'Device Disconnect & Orphan Lease Reclaim Routine',
      createdBy: 'operator.hardening',
      authorizedActorId: 'operator.hardening',
      trigger: { kind: 'manual_sequence' },
      boundDeviceIds: [devId],
      steps: [
        {
          stepId: 'plc_read',
          compileRequest: {
            operationKey: 'op.industrial.read_plc_registers',
            targetDeviceId: devId,
            preferredManufacturerId: 'siemens',
            parameters: { unitId: 1, startAddress: 0, quantity: 2 },
          },
        },
      ],
    });
    await platform.operations.are.approveRoutine(routine.routineId, 'operator.hardening');

    // Acquire an exclusive URAL lease referencing the bound device
    const devLease = await platform.arbitrator.requestLease({
      resourceKey: `device:${devId}:cap.industrial.plc.read`,
      ownerSystemId: devId,
      requesterSystemId: 'operator.hardening',
      holderNodeId: platform.nodeIdentity.getNodeId(),
      mode: 'exclusive',
      priority: 50,
      ttlSeconds: 60,
      purpose: 'Active PLC session prior to sudden cable pull',
    });
    assert.equal(devLease.granted, true);

    // Sudden device disconnect MUST pause routine AND reclaim orphaned URAL lease
    const disc = await platform.operations.are.handleDeviceDisconnect(devId, 'Ethernet link lost');
    assert.ok(disc.pausedRoutineIds.includes(routine.routineId));
    assert.ok(disc.reclaimedLeaseCount >= 1, 'Device disconnect must reclaim orphaned URAL leases');
    assert.equal(
      platform.arbitrator.listLeases(false).some((l) => l.resourceKey.includes(devId)),
      false,
      'Zero orphaned URAL leases may remain after device disconnect'
    );
    assert.equal(platform.operations.are.getRoutine(routine.routineId)?.state, 'paused_device_disconnected');

    // Direct resume MUST be blocked until full reconnect revalidation
    await assert.rejects(() => platform.operations.are.resumeRoutine(routine.routineId, 'operator.hardening'));

    // Premature reconnect BEFORE UDCR re-verification MUST fail
    const premature = await platform.operations.are.handleDeviceReconnect(devId);
    assert.equal(premature.revalidated, false);
    assert.ok(premature.blockedRoutineIds.includes(routine.routineId));

    // Re-verify UDCR device -> full reconnect revalidation succeeds and resumes routine cleanly
    await platform.udcr.advanceVerificationStage({
      deviceId: devId,
      stage: 'connected',
      method: 'tcp_reconnect',
      detail: 'Link restored',
    });
    await platform.udcr.advanceVerificationStage({
      deviceId: devId,
      stage: 'operational',
      method: 'live_readback',
      detail: 'Handshake verified',
    });
    const reval = await platform.operations.are.handleDeviceReconnect(devId);
    assert.equal(reval.revalidated, true);
    assert.ok(reval.resumedRoutineIds.includes(routine.routineId));
    assert.equal(platform.operations.are.getRoutine(routine.routineId)?.state, 'active');
  });

  it('10. [ARE + API] Recovers mid-run persisted routines cleanly across restart and enforces EAC auth on operational endpoints', async () => {
    const sharedStorage = new MemoryStorageAdapter();
    const are1 = new AutonomousRoutineEngine({
      catalogue: platform.operations.catalogue,
      uoic: platform.operations.uoic,
      uecl: platform.operations.uecl,
      arbitrator: platform.arbitrator,
      udcr: platform.udcr,
      sdim: platform.sdim,
      security: platform.security,
      saie: platform.saie,
      dacp: platform.dacp,
      storage: sharedStorage,
    });
    const created = await are1.createRoutine({
      name: 'Crash Recovery Persisted Routine',
      createdBy: 'operator.hardening',
      authorizedActorId: 'operator.hardening',
      trigger: { kind: 'manual_sequence' },
      autoApproveStandard: true,
      steps: [{ stepId: 's1', compileRequest: { operationKey: 'op.host.inspect_telemetry' } }],
    });
    // Simulate sudden crash while state='running' in storage
    await sharedStorage.set('sosc_are_routines', created.routineId, { ...created, state: 'running' });
    are1.close();

    // New engine instance hydrates from same storage -> recovers cleanly to 'active' and persists recovered state
    const are2 = new AutonomousRoutineEngine({
      catalogue: platform.operations.catalogue,
      uoic: platform.operations.uoic,
      uecl: platform.operations.uecl,
      arbitrator: platform.arbitrator,
      udcr: platform.udcr,
      sdim: platform.sdim,
      security: platform.security,
      saie: platform.saie,
      dacp: platform.dacp,
      storage: sharedStorage,
    });
    await are2.hydrate();
    const recovered = are2.getRoutine(created.routineId);
    assert.equal(recovered?.state, 'active');
    const persistedAfterRecover = await sharedStorage.get<{ state: string }>('sosc_are_routines', created.routineId);
    assert.equal(persistedAfterRecover?.state, 'active');
    const postRecoverRun = await are2.triggerRoutineRun(created.routineId, 'post_crash_recovery');
    assert.equal(postRecoverRun.status, 'succeeded');
    are2.close();

    // REST API auth boundary: unauthenticated requests MUST be rejected (401), authenticated compile returns sealed IR
    const unauthRes = await fetch(`${baseUrl}/operations/compile`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ operationKey: 'op.host.inspect_telemetry' }),
    });
    assert.equal(unauthRes.status, 401);

    const authRes = await fetch(`${baseUrl}/operations/compile`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${operatorToken}`,
      },
      body: JSON.stringify({ operationKey: 'op.host.inspect_telemetry' }),
    });
    assert.equal(authRes.status, 200);
    const compiled = (await authRes.json()) as { executable: boolean; irIntegritySha256: string };
    assert.equal(compiled.executable, true);
    assert.equal(compiled.irIntegritySha256.length, 64);
  });
});
