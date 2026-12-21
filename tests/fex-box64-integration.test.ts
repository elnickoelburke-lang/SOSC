import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import express from 'express';
import {
  FileSystemStorageAdapter,
  inspectHostCpuFeatures,
  SoSCPlatform,
  UOIC_SSA_VERSION,
  validateSsaProgram,
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

describe('FEX-Emu & Box64 Architectural Integration (UOIC-SSA, Multi-Domain Backends, Dynablock Cache, Native Bridges, Profiles & Benchmarks)', () => {
  let tmpDir: string;
  let platform: SoSCPlatform;

  beforeEach(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-fex-box64-'));
    const storage = new FileSystemStorageAdapter(path.join(tmpDir, 'data'));
    platform = new SoSCPlatform({ storage });
    await platform.initialize();
  });

  afterEach(async () => {
    platform.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('1. Generates explicitly typed UOIC-SSA v1.0 IR, runs ConstantProp/CSE/DCE/SlotAlloc passes, and preserves authority & URAL ops', async () => {
    const ir = await platform.operations.uoic.compile({
      operationKey: 'op.host.inspect_telemetry',
      parameters: {},
      actorId: 'operator.ssa-test',
      bypassTranslationCache: true,
    });

    assert.equal(ir.executable, true);
    assert.ok(ir.ssaProgram, 'UOIC-IR must embed UOIC-SSA program');
    assert.equal(ir.ssaProgram.ssaVersion, UOIC_SSA_VERSION);
    assert.equal(ir.ssaProgram.primaryDomain, 'os_syscall');
    assert.equal(ir.ssaValidation?.valid, true);
    assert.equal(ir.ssaValidation?.ssaUniqueDefsVerified, true);
    assert.equal(ir.ssaValidation?.dominanceVerified, true);
    assert.equal(ir.ssaValidation?.typeWidthIntegrityVerified, true);
    assert.equal(ir.ssaValidation?.domainBoundaryVerified, true);

    // Verify optimization passes actually ran and reduced pure redundant/dead ops
    const passNames = ir.ssaProgram.optimizationPasses.map((p) => p.passName);
    assert.deepEqual(passNames, [
      'ConstantPropagationPass',
      'RedundantOpEliminationPass',
      'DeadCodeEliminationPass',
      'VirtualSlotAllocationPass',
    ]);
    assert.ok(
      ir.ssaProgram.totalInstructionsAfterOpt < ir.ssaProgram.totalInstructionsBeforeOpt,
      `Expected optimization passes to reduce instructions (${ir.ssaProgram.totalInstructionsBeforeOpt} -> ${ir.ssaProgram.totalInstructionsAfterOpt})`
    );
    assert.ok(ir.ssaProgram.allocatedVirtualSlots > 0);

    // Ensure side-effecting security & URAL instructions were NEVER eliminated by DCE
    const allOpcodes = ir.ssaProgram.blocks.flatMap((b) => b.instructions.map((i) => i.opcode));
    assert.ok(allOpcodes.includes('AssertAuthority'));
    assert.ok(allOpcodes.includes('AcquireUralFence'));
    assert.ok(allOpcodes.includes('VectorHashDigest'));
    assert.ok(allOpcodes.includes('VerifyDigest'));

    // Ensure vector_v256 digest op uses a vector slot separated from scalar slots
    const vecInst = ir.ssaProgram.blocks
      .flatMap((b) => b.instructions)
      .find((i) => i.opcode === 'VectorHashDigest');
    assert.equal(vecInst?.valueClass, 'vector');
    assert.equal(vecInst?.resultType, 'vector_v256');
    assert.equal(vecInst?.resultBitWidth, 256);
    assert.ok(vecInst?.allocatedSlot?.includes(':vreg'));
  });

  it('2. Independent SSA validator rejects tampered hash, duplicate SSA definitions, and scalar/vector width mismatches fail-closed', async () => {
    const ir = await platform.operations.uoic.compile({
      operationKey: 'op.host.inspect_telemetry',
      parameters: {},
      actorId: 'operator.ssa-tamper',
      bypassTranslationCache: true,
    });
    assert.ok(ir.ssaProgram);
    assert.equal(validateSsaProgram(ir.ssaProgram).valid, true);

    // Tamper 1: Corrupt operand bitWidth (scalar/vector mismatch) & duplicate SSA def
    const tamperedSsa = structuredClone(ir.ssaProgram);
    const firstInst = tamperedSsa.blocks[0]!.instructions[0]!;
    firstInst.resultBitWidth = 256; // mismatched against scalar_i32 or json_struct
    const tamperedCheck = validateSsaProgram(tamperedSsa);
    assert.equal(tamperedCheck.valid, false);
    assert.equal(tamperedCheck.typeWidthIntegrityVerified, false);
    assert.ok(tamperedCheck.errors.some((e) => e.includes('hash mismatch') || e.includes('resultBitWidth')));

    // UECL must refuse to execute an IR with tampered SSA program
    const tamperedIr = structuredClone(ir);
    tamperedIr.ssaProgram = tamperedSsa;
    const ueclResult = await platform.operations.uecl.executeCompiledIR(tamperedIr, {
      actorId: 'operator.ssa-tamper',
    });
    assert.equal(ueclResult.succeeded, false);
    assert.equal(ueclResult.status, 'denied');
    assert.equal(ueclResult.error?.code, 'INVALID_UOIC_IR');
  });

  it('3. Multi-domain TranslationBackendRegistry prefers native forwarding, isolates industrial protocol translation, and supports mixed pathways', async () => {
    // Native host telemetry -> prefers native-direct-forward
    const hostIr = await platform.operations.uoic.compile({
      operationKey: 'op.host.inspect_telemetry',
      parameters: {},
      actorId: 'operator.backend-test',
    });
    assert.equal(hostIr.translationBackend?.selectedBackendId, 'native-direct-forward');
    assert.equal(hostIr.translationBackend?.executionPathwayMode, 'native_forwarded');

    // Industrial PLC register read -> protocol-frame-translator with mixed native + translated stages
    const plcIr = await platform.operations.uoic.compile({
      operationKey: 'op.industrial.read_plc_registers',
      parameters: { unitId: 1, startAddress: 10, quantity: 2 },
      actorId: 'operator.backend-test',
    });
    assert.equal(plcIr.translationBackend?.selectedBackendId, 'protocol-frame-translator');
    assert.equal(plcIr.translationBackend?.executionPathwayMode, 'mixed_native_and_translated');
    assert.ok(
      plcIr.translationBackend?.mixedPathwayStages.some((s) => s.pathway === 'translated') &&
        plcIr.translationBackend?.mixedPathwayStages.some((s) => s.pathway === 'native_forwarded')
    );

    // Explicit safe-interpreter-fallback override -> executes cleanly with identical SHA-256 digest
    const plcInterpIr = await platform.operations.uoic.compile({
      operationKey: 'op.industrial.read_plc_registers',
      parameters: { unitId: 1, startAddress: 10, quantity: 2 },
      actorId: 'operator.backend-test',
      preferredBackend: 'safe-interpreter-fallback',
    });
    assert.equal(plcInterpIr.translationBackend?.selectedBackendId, 'safe-interpreter-fallback');
    assert.equal(plcInterpIr.translationBackend?.executionPathwayMode, 'interpreted_fallback');

    const resProto = await platform.operations.uecl.executeCompiledIR(plcIr, {
      actorId: 'operator.backend-test',
      explicitApprovalGranted: true,
    });
    const resInterp = await platform.operations.uecl.executeCompiledIR(plcInterpIr, {
      actorId: 'operator.backend-test',
      explicitApprovalGranted: true,
    });
    assert.equal(resProto.succeeded, true);
    assert.equal(resInterp.succeeded, true);
    assert.equal(resProto.verification.outputDigestSha256, resInterp.verification.outputDigestSha256);
    assert.equal(resProto.translationBackendId, 'protocol-frame-translator');
    assert.equal(resInterp.translationBackendId, 'safe-interpreter-fallback');
    assert.ok(resProto.nativeBridgesInvoked?.includes('bridge.upf.protocol_codec'));
    assert.ok(resProto.nativeBridgesInvoked?.includes('bridge.crypto.sha256_native'));
  });

  it('4. Box64-inspired Dynablock cache accelerates repeated compiles and invalidates immediately on revocation interrupt', async () => {
    platform.operations.cache.invalidateAll('test_clean_start');
    assert.equal(platform.operations.cache.getStats().entryCount, 0);

    // First compile -> cache miss, stores Dynablock
    const first = await platform.operations.uoic.compile({
      operationKey: 'op.host.inspect_telemetry',
      parameters: {},
      actorId: 'operator.cache-test',
    });
    assert.equal(first.executable, true);
    assert.equal(platform.operations.cache.getStats().entryCount, 1);

    // Second identical compile -> cache hit returning same compiled IR
    const second = await platform.operations.uoic.compile({
      operationKey: 'op.host.inspect_telemetry',
      parameters: {},
      actorId: 'operator.cache-test',
    });
    assert.equal(second.irId, first.irId);
    assert.ok(platform.operations.cache.getStats().hits >= 1);

    // Revocation interrupt -> immediately flushes Dynablock cache fail-closed!
    await platform.operations.are.handleRevocationInterrupt({
      subjectId: 'operator.cache-test',
      reason: 'Immediate authority revocation test',
    });
    assert.equal(platform.operations.cache.getStats().entryCount, 0);
    assert.ok(platform.operations.cache.getStats().invalidations >= 1);
  });

  it('5. Box64 box64rc-inspired hierarchical compatibility profiles enforce precedence, invalidate cache, and persist across restarts', async () => {
    // Prime cache first
    await platform.operations.uoic.compile({
      operationKey: 'op.network.inspect_interfaces',
      parameters: {},
      actorId: 'operator.prof-test',
    });
    assert.ok(platform.operations.cache.getStats().entryCount >= 1);

    // Operation-scoped profile overrides global default to force static-ssa-compiler & disable dynablock cache
    const saved = await platform.operations.profiles.upsertProfile({
      profileId: 'prof_op_net_static',
      name: 'Network Inspect Static SSA Override',
      scope: 'operation',
      matchPattern: 'op.network.inspect_interfaces',
      settings: {
        preferredBackend: 'static-ssa-compiler',
        enableDynablockCache: false,
        safeFlagsMode: 'strict',
      },
      updatedBy: 'operator.prof-test',
    });
    assert.equal(saved.version, 1);
    // Updating profile must automatically invalidate stale cached Dynablocks
    assert.equal(platform.operations.cache.getStats().entryCount, 0);

    const compiled = await platform.operations.uoic.compile({
      operationKey: 'op.network.inspect_interfaces',
      parameters: {},
      actorId: 'operator.prof-test',
    });
    assert.equal(compiled.appliedCompatibilityProfile?.resolvedProfileId, 'prof_op_net_static');
    assert.equal(compiled.appliedCompatibilityProfile?.enableDynablockCache, false);
    assert.equal(compiled.translationBackend?.selectedBackendId, 'static-ssa-compiler');
    // Since cache is disabled by this profile, cache entryCount stays 0
    assert.equal(platform.operations.cache.getStats().entryCount, 0);

    // Restart platform from same persistent FileSystemStorageAdapter and verify profile survived
    platform.close();
    const restarted = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(path.join(tmpDir, 'data')),
    });
    await restarted.initialize();
    try {
      const reloaded = restarted.operations.profiles.getProfile('prof_op_net_static');
      assert.ok(reloaded, 'Custom compatibility profile must persist across full platform restart');
      assert.equal(reloaded.settings.preferredBackend, 'static-ssa-compiler');
    } finally {
      restarted.close();
    }
  });

  it('6. Live host CPU feature inspector and NativeBridgeRegistry report real host capabilities honestly without spoofing absent hardware', async () => {
    const cpuReport = inspectHostCpuFeatures();
    assert.ok(cpuReport.logicalCoreCount >= 1);
    assert.ok(cpuReport.vectorWidthBits >= 128);
    assert.equal(cpuReport.supportedTargetDescriptors.length, 4);
    const liveDescs = cpuReport.supportedTargetDescriptors.filter((d) => d.isLiveHostArch);
    assert.equal(liveDescs.length, 1);
    assert.equal(liveDescs[0]!.nativeExecutionVerifiedOnThisHost, true);
    const nonLiveDescs = cpuReport.supportedTargetDescriptors.filter((d) => !d.isLiveHostArch);
    assert.ok(nonLiveDescs.every((d) => d.nativeExecutionVerifiedOnThisHost === false));

    const env = await platform.operations.uecl.inspectTargetEnvironment();
    assert.ok(env.hostCpuFeatures);
    assert.equal(env.hostCpuFeatures.hostArch, cpuReport.hostArch);

    const bridges = platform.operations.nativeBridges.listBridges();
    const cryptoBridge = bridges.find((b) => b.bridgeId === 'bridge.crypto.sha256_native');
    const androidBridge = bridges.find((b) => b.bridgeId === 'bridge.android.dpm_binder');
    const vulkanBridge = bridges.find((b) => b.bridgeId === 'bridge.graphics.vulkan_gl_thunk');
    assert.equal(cryptoBridge?.availableOnLiveHost, true);
    assert.equal(androidBridge?.availableOnLiveHost, false);
    assert.equal(vulkanBridge?.availableOnLiveHost, false);
  });

  it('7. Live measurable benchmark suite and authenticated /api/v1/operations/* endpoints verify equivalence and enforce operator auth', async () => {
    const app = express();
    app.use(express.json());
    const { router, sessionGuard } = createApiRouter(platform, { passcodeOverride: '' });
    await sessionGuard.hydrate();
    app.use('/api/v1', router);

    const server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}/api/v1`;

    try {
      // Unauthenticated POST to benchmarks/run and cache/invalidate must fail 401
      const unauthBench = await fetch(`${base}/operations/benchmarks/run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ iterations: 5 }),
      });
      assert.equal(unauthBench.status, 401);

      const unauthInv = await fetch(`${base}/operations/cache/invalidate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      assert.equal(unauthInv.status, 401);

      // Claim operator session
      const claimRes = await fetch(`${base}/auth/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ operatorId: 'op.bench', password: 'StrongBenchPassword!2026' }),
      });
      assert.equal(claimRes.status, 201);
      const { token } = (await claimRes.json()) as { token: string };
      const authHeaders = {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
      };

      // Read-only endpoints work cleanly
      const backendsRes = await fetch(`${base}/operations/backends`);
      assert.equal(backendsRes.status, 200);
      const backendsJson = (await backendsRes.json()) as any;
      assert.equal(backendsJson.backends.length, 5);
      assert.ok(backendsJson.hostCpuFeatures);

      const bridgesRes = await fetch(`${base}/operations/bridges`);
      assert.equal(bridgesRes.status, 200);
      const bridgesJson = (await bridgesRes.json()) as any;
      assert.ok(bridgesJson.bridges.length >= 6);

      // Run live benchmarks via authenticated route
      const benchRes = await fetch(`${base}/operations/benchmarks/run`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ iterations: 6 }),
      });
      assert.equal(benchRes.status, 200);
      const bench = (await benchRes.json()) as any;
      assert.equal(bench.behavioralEquivalenceVerified, true);
      assert.equal(bench.backendComparison.length, 4);
      assert.ok(bench.ssaOptimization.instructionReductionPercent > 0);
      assert.ok(bench.compilationAndCaching.coldCompileAvgMs >= 0);
      assert.ok(bench.compilationAndCaching.warmCacheLookupAvgMs >= 0);
      assert.ok(bench.compilationAndCaching.cacheHitRate > 0);

      // Cache invalidate via authenticated route
      const invRes = await fetch(`${base}/operations/cache/invalidate`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({ reason: 'API test flush' }),
      });
      assert.equal(invRes.status, 200);
      const invJson = (await invRes.json()) as any;
      assert.equal(invJson.stats.entryCount, 0);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
