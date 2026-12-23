import assert from 'node:assert/strict';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import {
  computeFileSha256,
  detectHostArchitectureProfile,
  FileSystemStorageAdapter,
  generateEd25519PublisherKeyPair,
  MemoryStorageAdapter,
  ResourceArbitrator,
  SecurityEngine,
  signUmadeBinaryEntry,
  signUmadeManifest,
  SoSCPlatform,
  UMADE_CAPABILITY_ID,
  UMADE_MANIFEST_SCHEMA_VERSION,
  UMADE_SYSTEM_ID,
  UmadeArchitectureProfile,
  UmadeDeploymentEngine,
  UmadeDeploymentManifest,
  UmadeManifestBinaryEntry,
  validateUmadeManifest,
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

async function setupAuthorizedActor(
  security: SecurityEngine,
  actorId: string,
  scopes: string[]
): Promise<void> {
  await security.registerIdentity(actorId, `Actor ${actorId}`, 'local_host', 'verified');
  const req = await security.requestPermission({
    subjectSystemId: actorId,
    targetSystemId: UMADE_SYSTEM_ID,
    capabilityId: UMADE_CAPABILITY_ID,
    requestedScopes: scopes,
    justification: 'UMADE automated verification test grant',
    requestedBy: actorId,
  });
  await security.approvePermissionRequest(req.requestId, 'test-operator', 'Approved for test');
}

function makeSignedEntry(
  overrides: Partial<Omit<UmadeManifestBinaryEntry, 'signature'>>,
  signer: { publisherId: string; keyId: string; privateKeyPem: string }
): UmadeManifestBinaryEntry {
  const base: Omit<UmadeManifestBinaryEntry, 'signature'> = {
    entryId: `entry-${Math.random().toString(16).slice(2, 10)}`,
    componentId: 'sosc.arch-probe',
    version: '1.0.0',
    os: 'linux',
    cpuArch: 'x86_64',
    abi: 'linux-gnu-sysv-amd64',
    minOsVersion: '1.0',
    requiredDependencies: ['os:linux'],
    runtimeRequirements: {
      minMemoryMb: 16,
      requiresPrivilege: false,
    },
    hardwareCapabilities: [],
    fileFormat: 'elf64',
    binaryLocation: 'bin/probe-linux-x86_64',
    sha256: 'a'.repeat(64),
    sizeBytes: 128,
    buildProvenance: {
      repository: 'sosc/core',
      commitSha: 'abcdef1234',
      workflowName: 'umade-multiarch-build',
      buildTimestamp: new Date().toISOString(),
      toolchain: 'gcc 13',
      runnerOs: 'ubuntu-24.04',
      hardwareValidation: 'PENDING',
    },
    compatibilityStatus: 'verified_native',
    ...overrides,
  };
  return signUmadeBinaryEntry(base, signer);
}

function makeSignedManifest(
  binaries: UmadeManifestBinaryEntry[],
  signer: { publisherId: string; keyId: string; privateKeyPem: string },
  overrides?: Partial<Omit<UmadeDeploymentManifest, 'signature' | 'binaries'>>
): UmadeDeploymentManifest {
  const base: Omit<UmadeDeploymentManifest, 'signature'> = {
    schemaVersion: UMADE_MANIFEST_SCHEMA_VERSION,
    manifestId: `manifest-${Math.random().toString(16).slice(2, 10)}`,
    releaseVersion: '1.0.0',
    generatedAt: new Date().toISOString(),
    publisherId: signer.publisherId,
    binaries,
    ...overrides,
  };
  return signUmadeManifest(base, signer);
}

function makeSyntheticProfile(
  overrides: Partial<UmadeArchitectureProfile>
): UmadeArchitectureProfile {
  return {
    profileId: 'test-profile',
    detectedAt: new Date().toISOString(),
    hostname: 'test-node',
    cpuArch: 'x86_64',
    endianness: 'LE',
    wordSizeBits: 64,
    os: 'linux',
    osName: 'Debian GNU/Linux 12',
    osVersion: '12.0',
    kernelVersion: '6.8.0',
    abi: 'linux-gnu-sysv-amd64',
    callingConvention: 'System V AMD64 (glibc)',
    libc: 'glibc',
    libcVersion: '2.36',
    runtimeEnvironment: {
      runtime: 'node',
      version: process.versions.node,
      isContainerized: false,
    },
    instructionSetCapabilities: ['sse4_2', 'avx2'],
    nativeExecutionSupported: true,
    availableDependencies: ['os:linux', 'glibc:2.36', 'openssl:3.0.0'],
    translationEngines: [],
    restrictions: {
      isRootOrAdmin: false,
      privilegeElevationAllowed: false,
      autoPrivilegedInstallAllowed: false,
      notes: ['Synthetic test profile — physical hardware validation PENDING.'],
    },
    hardwareValidation: 'PENDING',
    ...overrides,
  };
}

describe('UMADE — Universal Multi-Architecture Deployment & Execution (15-Scenario Verification)', () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-umade-test-'));
  const artifactRoot = path.join(tempRoot, 'artifacts');
  fs.mkdirSync(artifactRoot, { recursive: true });

  after(() => {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  });

  async function createHarness() {
    const storage = new MemoryStorageAdapter();
    const security = new SecurityEngine(storage);
    const arbitrator = new ResourceArbitrator(storage);
    await security.hydrate();
    await arbitrator.hydrate();
    const engine = new UmadeDeploymentEngine(storage, security, arbitrator, {
      artifactRootDir: artifactRoot,
    });
    await engine.initialize();

    const keys = generateEd25519PublisherKeyPair();
    const signer = {
      publisherId: 'pub.sosc.official',
      keyId: 'ed25519-main-2026',
      privateKeyPem: keys.privateKeyPem,
    };
    await engine.registerTrustedPublisher(
      {
        publisherId: signer.publisherId,
        displayName: 'SoSC Official Build Pipeline',
        keyId: signer.keyId,
        publicKeyPem: keys.publicKeyPem,
      },
      'test-operator'
    );

    return { storage, security, arbitrator, engine, keys, signer };
  }

  it('1. Architecture identification separates CPU ISA, OS, version, libc, ABI, ISA capabilities & restrictions', () => {
    const profile = detectHostArchitectureProfile();
    assert.ok(profile.profileId.startsWith('host:'));
    assert.notEqual(profile.cpuArch, 'unknown');
    assert.notEqual(profile.os, 'unknown');
    assert.notEqual(profile.abi, 'unknown');
    assert.ok(profile.callingConvention.length > 0);
    assert.ok(profile.runtimeEnvironment.runtime === 'node');
    assert.equal(profile.restrictions.privilegeElevationAllowed, false);
    assert.equal(profile.restrictions.autoPrivilegedInstallAllowed, false);
    assert.equal(profile.hardwareValidation, 'VERIFIED_ON_HOST');
    assert.ok(Array.isArray(profile.translationEngines));
    assert.ok(profile.translationEngines.some((e) => e.engineId === 'fex_emu'));
    assert.ok(profile.translationEngines.some((e) => e.engineId === 'box64'));
    assert.ok(profile.translationEngines.some((e) => e.engineId === 'qemu_user'));
  });

  it('2. ABI compatibility rejects mismatched ABI even when CPU ISA and OS are identical', async () => {
    const { engine, signer } = await createHarness();
    const muslEntry = makeSignedEntry(
      {
        entryId: 'probe-linux-musl-x86_64',
        os: 'linux',
        cpuArch: 'x86_64',
        abi: 'linux-musl-sysv-amd64',
      },
      signer
    );
    const androidX64Entry = makeSignedEntry(
      {
        entryId: 'probe-android-x86_64',
        os: 'android',
        cpuArch: 'x86_64',
        abi: 'android-x86_64',
        requiredDependencies: [],
      },
      signer
    );
    const manifest = makeSignedManifest([muslEntry, androidX64Entry], signer);
    const reg = await engine.registerManifest(manifest, 'test-operator');
    assert.equal(reg.accepted, true);

    const glibcHost = makeSyntheticProfile({
      os: 'linux',
      cpuArch: 'x86_64',
      abi: 'linux-gnu-sysv-amd64',
      libc: 'glibc',
    });

    const selection = engine.selectBinary('sosc.arch-probe', glibcHost);
    assert.equal(selection.selectedMode, 'rejected');
    assert.ok(
      selection.rejectionReasons.some((r) => /ABI mismatch despite shared ISA/i.test(r)),
      `Expected ABI mismatch reason, got: ${selection.rejectionReasons.join('; ')}`
    );
  });

  it('3. Operating-system compatibility rejects mismatched OS and unmet minOsVersion', async () => {
    const { engine, signer } = await createHarness();
    const winEntry = makeSignedEntry(
      {
        entryId: 'probe-win-x64',
        os: 'windows',
        cpuArch: 'x86_64',
        abi: 'win64-msvc-x64',
        fileFormat: 'pe64',
        requiredDependencies: [],
      },
      signer
    );
    const newerLinuxEntry = makeSignedEntry(
      {
        entryId: 'probe-linux-future-os',
        os: 'linux',
        cpuArch: 'x86_64',
        abi: 'linux-gnu-sysv-amd64',
        minOsVersion: '99.0',
      },
      signer
    );
    const reg = await engine.registerManifest(
      makeSignedManifest([winEntry, newerLinuxEntry], signer),
      'test-operator'
    );
    assert.equal(reg.accepted, true);

    const linuxHost = makeSyntheticProfile({
      os: 'linux',
      osVersion: '12.0',
      cpuArch: 'x86_64',
      abi: 'linux-gnu-sysv-amd64',
    });

    const selection = engine.selectBinary('sosc.arch-probe', linuxHost);
    assert.equal(selection.selectedMode, 'rejected');
    assert.ok(selection.rejectionReasons.some((r) => /OS mismatch/i.test(r)));
    assert.ok(selection.rejectionReasons.some((r) => /Minimum OS version/i.test(r)));
  });

  it('4. Native binary selection ranks best verified native candidate and validates macOS Universal Mach-O only on macOS', async () => {
    const { engine, signer } = await createHarness();
    const v1 = makeSignedEntry(
      {
        entryId: 'probe-linux-x64-v1',
        version: '1.0.0',
        os: 'linux',
        cpuArch: 'x86_64',
        abi: 'linux-gnu-sysv-amd64',
        compatibilityStatus: 'ci_built_pending_hardware',
      },
      signer
    );
    const v2 = makeSignedEntry(
      {
        entryId: 'probe-linux-x64-v2',
        version: '2.1.0',
        os: 'linux',
        cpuArch: 'x86_64',
        abi: 'linux-gnu-sysv-amd64',
        compatibilityStatus: 'verified_native',
      },
      signer
    );
    const macUniversal = makeSignedEntry(
      {
        entryId: 'probe-macos-universal',
        version: '2.1.0',
        os: 'macos',
        cpuArch: 'universal',
        abi: 'darwin-macho-universal',
        supportedArchitectures: ['arm64', 'x86_64'],
        fileFormat: 'macho-universal',
        minOsVersion: '13.0',
        requiredDependencies: [],
      },
      signer
    );

    const reg = await engine.registerManifest(
      makeSignedManifest([v1, v2, macUniversal], signer),
      'test-operator'
    );
    assert.equal(reg.accepted, true);

    const linuxHost = makeSyntheticProfile({
      os: 'linux',
      cpuArch: 'x86_64',
      abi: 'linux-gnu-sysv-amd64',
    });
    const linuxSel = engine.selectBinary('sosc.arch-probe', linuxHost);
    assert.equal(linuxSel.selectedMode, 'native');
    assert.equal(linuxSel.selectedEntry?.entryId, 'probe-linux-x64-v2');

    const macArm64Host = makeSyntheticProfile({
      os: 'macos',
      osVersion: '14.5',
      cpuArch: 'arm64',
      abi: 'darwin-macho-arm64',
      libc: 'libsystem',
      availableDependencies: ['os:macos'],
    });
    const macSel = engine.selectBinary('sosc.arch-probe', macArm64Host);
    assert.equal(macSel.selectedMode, 'native');
    assert.equal(macSel.selectedEntry?.entryId, 'probe-macos-universal');
  });

  it('5. Incompatible binary rejection fails closed and never executes', async () => {
    const { engine, security, signer } = await createHarness();
    await setupAuthorizedActor(security, 'actor.deployer', ['umade:deploy', 'umade:execute']);

    const arm32Entry = makeSignedEntry(
      {
        entryId: 'probe-android-arm32',
        os: 'android',
        cpuArch: 'arm32',
        abi: 'armeabi-v7a',
        fileFormat: 'apk',
        requiredDependencies: [],
      },
      signer
    );
    await engine.registerManifest(makeSignedManifest([arm32Entry], signer), 'test-operator');

    const linuxX64 = makeSyntheticProfile({
      os: 'linux',
      cpuArch: 'x86_64',
      abi: 'linux-gnu-sysv-amd64',
    });
    const deployment = await engine.deployAndExecute({
      componentId: 'sosc.arch-probe',
      actorId: 'actor.deployer',
      targetProfile: linuxX64,
      executeAfterVerify: true,
    });

    assert.equal(deployment.status, 'rejected_incompatible');
    assert.equal(deployment.executionMode, 'none');
    assert.equal(deployment.executionResult, undefined);
  });

  it('6. Missing dependencies reject deployment with rejected_dependency and report exact missing deps', async () => {
    const { engine, security, signer } = await createHarness();
    await setupAuthorizedActor(security, 'actor.deployer', ['umade:deploy']);

    const depHeavyEntry = makeSignedEntry(
      {
        entryId: 'probe-cuda-required',
        os: 'linux',
        cpuArch: 'x86_64',
        abi: 'linux-gnu-sysv-amd64',
        requiredDependencies: ['os:linux', 'glibc:99.5', 'cuda:12.4'],
      },
      signer
    );
    await engine.registerManifest(makeSignedManifest([depHeavyEntry], signer), 'test-operator');

    const linuxHost = makeSyntheticProfile({
      availableDependencies: ['os:linux', 'glibc:2.36'],
    });
    const selection = engine.selectBinary('sosc.arch-probe', linuxHost);
    assert.equal(selection.selectedMode, 'rejected');
    assert.deepEqual(selection.candidatesEvaluated[0].missingDependencies, [
      'glibc:99.5',
      'cuda:12.4',
    ]);

    const deployment = await engine.deployAndExecute({
      componentId: 'sosc.arch-probe',
      actorId: 'actor.deployer',
      targetProfile: linuxHost,
    });
    assert.equal(deployment.status, 'rejected_dependency');
    assert.equal(deployment.verification.dependenciesVerified, false);
  });

  it('7. Signature verification rejects untrusted publishers and tampered Ed25519 signatures fail-closed', async () => {
    const { engine, signer } = await createHarness();
    const rogueKeys = generateEd25519PublisherKeyPair();

    // 7a. Untrusted publisher manifest rejected
    const rogueSigner = {
      publisherId: 'pub.rogue.untrusted',
      keyId: 'rogue-key-1',
      privateKeyPem: rogueKeys.privateKeyPem,
    };
    const rogueEntry = makeSignedEntry({ entryId: 'rogue-entry' }, rogueSigner);
    const rogueManifest = makeSignedManifest([rogueEntry], rogueSigner);
    const rogueReg = await engine.registerManifest(rogueManifest, 'test-operator');
    assert.equal(rogueReg.accepted, false);
    assert.ok(rogueReg.errors.some((e) => /not trusted/i.test(e)));

    // 7b. Tampered manifest signature rejected
    const validEntry = makeSignedEntry({ entryId: 'tamper-entry' }, signer);
    const signedManifest = makeSignedManifest([validEntry], signer);
    const tamperedManifest: UmadeDeploymentManifest = {
      ...signedManifest,
      releaseVersion: '9.9.9',
    };
    const tamperReg = await engine.registerManifest(tamperedManifest, 'test-operator');
    assert.equal(tamperReg.accepted, false);
    assert.ok(tamperReg.errors.some((e) => /signature verification failed/i.test(e)));

    // 7c. Valid manifest wrapper containing an entry with a forged/tampered entry signature is rejected at selection
    const forgedEntry: UmadeManifestBinaryEntry = {
      ...validEntry,
      sha256: 'b'.repeat(64), // mutated after entry signature
    };
    const wrapperManifest = makeSignedManifest([forgedEntry], signer);
    const wrapperReg = await engine.registerManifest(wrapperManifest, 'test-operator');
    assert.equal(wrapperReg.accepted, true);

    const linuxHost = makeSyntheticProfile({});
    const sel = engine.selectBinary('sosc.arch-probe', linuxHost);
    assert.equal(sel.selectedMode, 'rejected');
    assert.equal(sel.candidatesEvaluated[0].signatureValid, false);
  });

  it('8. Checksum mismatch aborts deployment fail-closed with rejected_integrity', async () => {
    const { engine, security, signer } = await createHarness();
    await setupAuthorizedActor(security, 'actor.deployer', ['umade:deploy', 'umade:execute']);

    const binRel = 'checksum-test/probe.sh';
    const binFull = path.join(artifactRoot, binRel);
    fs.mkdirSync(path.dirname(binFull), { recursive: true });
    fs.writeFileSync(binFull, '#!/bin/sh\necho "original"\n', { mode: 0o755 });
    const originalSha = computeFileSha256(binFull);

    const entry = makeSignedEntry(
      {
        entryId: 'probe-checksum-target',
        binaryLocation: binRel,
        sha256: originalSha,
      },
      signer
    );
    await engine.registerManifest(makeSignedManifest([entry], signer), 'test-operator');

    // Tamper with 1 byte on disk after manifest signing
    fs.writeFileSync(binFull, '#!/bin/sh\necho "tampered"\n', { mode: 0o755 });

    const deployment = await engine.deployAndExecute({
      componentId: 'sosc.arch-probe',
      actorId: 'actor.deployer',
      targetProfile: makeSyntheticProfile({}),
      executeAfterVerify: true,
    });

    assert.equal(deployment.status, 'rejected_integrity');
    assert.equal(deployment.verification.checksumVerified, false);
    assert.ok(/SHA-256 integrity mismatch/i.test(deployment.reason));
  });

  it('9. Manifest validation enforces JSON Schema v1.0.0, SHA-256 format, unique entryIds & rejects unsigned manifests', async () => {
    const { engine, signer } = await createHarness();

    // Missing required fields + invalid schemaVersion
    const badSchema = validateUmadeManifest({
      schemaVersion: '2.0.0',
      manifestId: 'x',
      binaries: [],
    });
    assert.equal(badSchema.valid, false);
    assert.ok(badSchema.errors.length >= 2);

    // Invalid SHA-256 format
    const badShaEntry = makeSignedEntry(
      {
        entryId: 'bad-sha-entry',
        sha256: 'not-a-valid-hex-sha256',
      },
      signer
    );
    const badShaRes = validateUmadeManifest(makeSignedManifest([badShaEntry], signer));
    assert.equal(badShaRes.valid, false);

    // Duplicate entryId rejection
    const dupA = makeSignedEntry({ entryId: 'dup-entry-id' }, signer);
    const dupB = makeSignedEntry({ entryId: 'dup-entry-id', version: '1.0.1' }, signer);
    const dupRes = validateUmadeManifest(makeSignedManifest([dupA, dupB], signer));
    assert.equal(dupRes.valid, false);
    assert.ok(dupRes.errors.some((e) => /Duplicate binary entryId/i.test(e)));

    // Valid schema but unsigned manifest rejected by engine fail-closed
    const okEntry = makeSignedEntry({ entryId: 'unsigned-manifest-entry' }, signer);
    const unsignedManifest = {
      schemaVersion: UMADE_MANIFEST_SCHEMA_VERSION,
      manifestId: 'manifest-unsigned-1',
      releaseVersion: '1.0.0',
      generatedAt: new Date().toISOString(),
      publisherId: signer.publisherId,
      binaries: [okEntry],
    };
    assert.equal(validateUmadeManifest(unsignedManifest).valid, true);
    const regUnsigned = await engine.registerManifest(unsignedManifest, 'test-operator');
    assert.equal(regUnsigned.accepted, false);
    assert.ok(regUnsigned.errors.some((e) => /Unsigned deployment manifests/i.test(e)));
  });

  it('10. Translation fallback selects authorized Box64/FEX only when no native binary exists and requires explicit authorization', async () => {
    const { engine, security, signer } = await createHarness();
    await setupAuthorizedActor(security, 'actor.translator', [
      'umade:deploy',
      'umade:execute_translated',
    ]);

    const binRel = 'translated/x64-probe.bin';
    const binFull = path.join(artifactRoot, binRel);
    fs.mkdirSync(path.dirname(binFull), { recursive: true });
    fs.writeFileSync(binFull, Buffer.from('ELF64-X86_64-PAYLOAD'));
    const sha = computeFileSha256(binFull);

    const x64Entry = makeSignedEntry(
      {
        entryId: 'probe-linux-x64-for-translation',
        os: 'linux',
        cpuArch: 'x86_64',
        abi: 'linux-gnu-sysv-amd64',
        binaryLocation: binRel,
        sha256: sha,
      },
      signer
    );
    await engine.registerManifest(makeSignedManifest([x64Entry], signer), 'test-operator');

    const arm64LinuxWithBox64 = makeSyntheticProfile({
      os: 'linux',
      cpuArch: 'arm64',
      abi: 'linux-gnu-aapcs64',
      translationEngines: [
        {
          engineId: 'box64',
          name: 'Box64',
          available: true,
          authorized: true,
          executablePath: '/usr/bin/box64',
          supportedHostOs: ['linux'],
          supportedHostArch: ['arm64'],
          supportedGuestTargets: [
            { os: 'linux', cpuArch: 'x86_64', abi: 'linux-gnu-sysv-amd64' },
          ],
          estimatedOverhead: 'low',
          memoryOverheadMb: 64,
          notes: 'Box64 translator available on ARM64 Linux.',
        },
        {
          engineId: 'qemu_user',
          name: 'QEMU User-Mode',
          available: true,
          authorized: true,
          executablePath: '/usr/bin/qemu-x86_64',
          supportedHostOs: ['linux'],
          supportedHostArch: ['arm64'],
          supportedGuestTargets: [
            { os: 'linux', cpuArch: 'x86_64', abi: 'linux-gnu-sysv-amd64' },
          ],
          estimatedOverhead: 'high',
          memoryOverheadMb: 160,
          notes: 'QEMU user-mode fallback.',
        },
      ],
    });

    // Selection prefers lower-overhead Box64 over QEMU and marks explicit authorization required
    const selection = engine.selectBinary('sosc.arch-probe', arm64LinuxWithBox64);
    assert.equal(selection.selectedMode, 'translation_available');
    assert.equal(selection.selectedTranslation?.engineId, 'box64');
    assert.equal(selection.selectedTranslation?.requiresExplicitAuthorization, true);

    // Without allowTranslation=true, deployment MUST fail closed
    const deniedNoFlag = await engine.deployAndExecute({
      componentId: 'sosc.arch-probe',
      actorId: 'actor.translator',
      targetProfile: arm64LinuxWithBox64,
      allowTranslation: false,
    });
    assert.equal(deniedNoFlag.status, 'rejected_security');

    // With allowTranslation=true and umade:execute_translated scope, deployment succeeds
    const allowedTranslated = await engine.deployAndExecute({
      componentId: 'sosc.arch-probe',
      actorId: 'actor.translator',
      targetProfile: arm64LinuxWithBox64,
      allowTranslation: true,
    });
    assert.equal(allowedTranslated.status, 'succeeded');
    assert.equal(allowedTranslated.executionMode, 'translated');
    assert.equal(allowedTranslated.translationEngineUsed, 'box64');
  });

  it('11. Permission rejection blocks unauthorized actors, missing scopes, and privilege-elevating binaries', async () => {
    const { engine, security, signer } = await createHarness();

    const binRel = 'perm-test/probe.bin';
    const binFull = path.join(artifactRoot, binRel);
    fs.mkdirSync(path.dirname(binFull), { recursive: true });
    fs.writeFileSync(binFull, Buffer.from('VALID-NATIVE-BIN'));
    const sha = computeFileSha256(binFull);

    const normalEntry = makeSignedEntry(
      {
        entryId: 'probe-perm-normal',
        binaryLocation: binRel,
        sha256: sha,
      },
      signer
    );
    const privEntry = makeSignedEntry(
      {
        entryId: 'probe-perm-privileged',
        componentId: 'sosc.priv-component',
        binaryLocation: binRel,
        sha256: sha,
        runtimeRequirements: {
          minMemoryMb: 16,
          requiresPrivilege: true,
        },
      },
      signer
    );
    await engine.registerManifest(
      makeSignedManifest([normalEntry, privEntry], signer),
      'test-operator'
    );

    const linuxHost = makeSyntheticProfile({});

    // 11a. Unregistered actor denied by SecurityEngine
    const unauthRes = await engine.deployAndExecute({
      componentId: 'sosc.arch-probe',
      actorId: 'actor.unknown',
      targetProfile: linuxHost,
    });
    assert.equal(unauthRes.status, 'rejected_security');
    assert.equal(unauthRes.verification.permissionAuthorized, false);

    // 11b. Actor with only umade:deploy cannot executeAfterVerify (requires umade:execute)
    await setupAuthorizedActor(security, 'actor.deploy-only', ['umade:deploy']);
    const missingExecScope = await engine.deployAndExecute({
      componentId: 'sosc.arch-probe',
      actorId: 'actor.deploy-only',
      targetProfile: linuxHost,
      executeAfterVerify: true,
    });
    assert.equal(missingExecScope.status, 'rejected_security');

    // 11c. Binary requesting privilege elevation is rejected fail-closed even for authorized actor
    await setupAuthorizedActor(security, 'actor.full', ['umade:deploy', 'umade:execute']);
    const privSel = engine.selectBinary('sosc.priv-component', linuxHost);
    assert.equal(privSel.selectedMode, 'rejected');
    assert.ok(privSel.rejectionReasons.some((r) => /privilege elevation/i.test(r)));
  });

  it('12. Revocation immediately blocks selection and deployment by entryId, sha256, or publisher', async () => {
    const { engine, security, signer } = await createHarness();
    await setupAuthorizedActor(security, 'actor.deployer', ['umade:deploy']);

    const binRel = 'revoke-test/probe.bin';
    const binFull = path.join(artifactRoot, binRel);
    fs.mkdirSync(path.dirname(binFull), { recursive: true });
    fs.writeFileSync(binFull, Buffer.from('REVOCABLE-BINARY'));
    const sha = computeFileSha256(binFull);

    const entry = makeSignedEntry(
      {
        entryId: 'probe-revocable-v1',
        binaryLocation: binRel,
        sha256: sha,
      },
      signer
    );
    await engine.registerManifest(makeSignedManifest([entry], signer), 'test-operator');

    const host = makeSyntheticProfile({});
    assert.equal(engine.selectBinary('sosc.arch-probe', host).selectedMode, 'native');

    await engine.revokeTarget(
      {
        targetType: 'sha256',
        targetId: sha,
        reason: 'CVE-2026-0001 vulnerability detected',
      },
      'security-officer'
    );

    const afterRevokeSel = engine.selectBinary('sosc.arch-probe', host);
    assert.equal(afterRevokeSel.selectedMode, 'rejected');
    assert.equal(afterRevokeSel.candidatesEvaluated[0].revoked, true);

    const deployAfterRevoke = await engine.deployAndExecute({
      componentId: 'sosc.arch-probe',
      actorId: 'actor.deployer',
      targetProfile: host,
    });
    assert.equal(deployAfterRevoke.status, 'rejected_revoked');
  });

  it('13. Rollback reverts to previous verified version and blocks rollback to revoked versions', async () => {
    const { engine, security, signer } = await createHarness();
    await setupAuthorizedActor(security, 'actor.deployer', ['umade:deploy', 'umade:rollback']);

    const v1Rel = 'rollback-test/v1.bin';
    const v2Rel = 'rollback-test/v2.bin';
    fs.mkdirSync(path.join(artifactRoot, 'rollback-test'), { recursive: true });
    fs.writeFileSync(path.join(artifactRoot, v1Rel), Buffer.from('VERSION-1.0.0'));
    fs.writeFileSync(path.join(artifactRoot, v2Rel), Buffer.from('VERSION-2.0.0'));

    const e1 = makeSignedEntry(
      {
        entryId: 'probe-rb-v1',
        version: '1.0.0',
        binaryLocation: v1Rel,
        sha256: computeFileSha256(path.join(artifactRoot, v1Rel)),
      },
      signer
    );
    const e2 = makeSignedEntry(
      {
        entryId: 'probe-rb-v2',
        version: '2.0.0',
        binaryLocation: v2Rel,
        sha256: computeFileSha256(path.join(artifactRoot, v2Rel)),
      },
      signer
    );
    await engine.registerManifest(makeSignedManifest([e1, e2], signer), 'test-operator');

    const host = makeSyntheticProfile({ hostname: 'node-rb-1' });
    const d1 = await engine.deployAndExecute({
      componentId: 'sosc.arch-probe',
      version: '1.0.0',
      actorId: 'actor.deployer',
      targetNodeId: 'node-rb-1',
      targetProfile: host,
    });
    assert.equal(d1.status, 'succeeded');

    const d2 = await engine.deployAndExecute({
      componentId: 'sosc.arch-probe',
      version: '2.0.0',
      actorId: 'actor.deployer',
      targetNodeId: 'node-rb-1',
      targetProfile: host,
    });
    assert.equal(d2.status, 'succeeded');

    const rb = await engine.rollbackComponent({
      componentId: 'sosc.arch-probe',
      targetNodeId: 'node-rb-1',
      actorId: 'actor.deployer',
      reason: 'Regression in v2.0.0',
    });
    assert.equal(rb.status, 'rolled_back');
    assert.equal(rb.fromVersion, '2.0.0');
    assert.equal(rb.toVersion, '1.0.0');
    assert.equal(rb.toEntryId, 'probe-rb-v1');

    // Now revoke both v1 and v2 and verify rollback fails closed
    await engine.revokeTarget(
      { targetType: 'entry', targetId: 'probe-rb-v1', reason: 'Revoked' },
      'security-officer'
    );
    await engine.revokeTarget(
      { targetType: 'entry', targetId: 'probe-rb-v2', reason: 'Revoked' },
      'security-officer'
    );
    const rbBlocked = await engine.rollbackComponent({
      componentId: 'sosc.arch-probe',
      targetNodeId: 'node-rb-1',
      actorId: 'actor.deployer',
    });
    assert.equal(rbBlocked.status, 'rejected');
    assert.ok(/revoked/i.test(rbBlocked.reason));
  });

  it('14. Concurrent deployment requests are arbitrated exclusively by URAL ResourceArbitrator', async () => {
    const { engine, security, arbitrator, signer } = await createHarness();
    await setupAuthorizedActor(security, 'actor.deployer', ['umade:deploy']);

    const binRel = 'concurrent-test/probe.bin';
    const binFull = path.join(artifactRoot, binRel);
    fs.mkdirSync(path.dirname(binFull), { recursive: true });
    fs.writeFileSync(binFull, Buffer.from('CONCURRENT-BIN'));
    const entry = makeSignedEntry(
      {
        entryId: 'probe-concurrent-v1',
        binaryLocation: binRel,
        sha256: computeFileSha256(binFull),
      },
      signer
    );
    await engine.registerManifest(makeSignedManifest([entry], signer), 'test-operator');

    // Pre-acquire the exclusive URAL lease to simulate an in-flight concurrent deployment
    const leaseRes = await arbitrator.requestLease({
      resourceKey: 'umade:deploy:sosc.arch-probe:node-busy',
      ownerSystemId: UMADE_SYSTEM_ID,
      requesterSystemId: 'actor.other-deployer',
      holderNodeId: 'node-busy',
      mode: 'exclusive',
      queueIfBusy: false,
      priority: 80,
      ttlSeconds: 30,
      purpose: 'Simulated concurrent UMADE deployment in progress',
    });
    assert.equal(leaseRes.granted, true);
    assert.ok(leaseRes.lease);

    const conflicted = await engine.deployAndExecute({
      componentId: 'sosc.arch-probe',
      actorId: 'actor.deployer',
      targetNodeId: 'node-busy',
      targetProfile: makeSyntheticProfile({ hostname: 'node-busy' }),
    });
    assert.equal(conflicted.status, 'rejected_arbitration');
    assert.equal(conflicted.verification.permissionAuthorized, true);
    assert.equal(conflicted.verification.arbitrationGranted, false);

    // Release lease and confirm deployment now succeeds cleanly
    await arbitrator.releaseLease(leaseRes.lease.leaseId, { actorSystemId: 'actor.other-deployer' });
    const succeeded = await engine.deployAndExecute({
      componentId: 'sosc.arch-probe',
      actorId: 'actor.deployer',
      targetNodeId: 'node-busy',
      targetProfile: makeSyntheticProfile({ hostname: 'node-busy' }),
    });
    assert.equal(succeeded.status, 'succeeded');
    assert.equal(succeeded.verification.arbitrationGranted, true);
  });

  it('15. Execution result reporting executes verified native host artifact and captures exitCode, stdout, duration & audit', async () => {
    const { engine, security, signer } = await createHarness();
    await setupAuthorizedActor(security, 'actor.executor', ['umade:deploy', 'umade:execute']);

    const hostProfile = engine.detectHostArchitecture();
    const binRel = 'exec-test/host-probe.sh';
    const binFull = path.join(artifactRoot, binRel);
    fs.mkdirSync(path.dirname(binFull), { recursive: true });
    fs.writeFileSync(
      binFull,
      '#!/bin/sh\necho "UMADE_NATIVE_OK:$1"\n',
      { mode: 0o755 }
    );
    fs.chmodSync(binFull, 0o755);

    const entry = makeSignedEntry(
      {
        entryId: 'probe-host-native-exec',
        os: hostProfile.os as any,
        cpuArch: hostProfile.cpuArch as any,
        abi: hostProfile.abi as any,
        minOsVersion: '1.0',
        requiredDependencies: [`os:${hostProfile.os}`],
        binaryLocation: binRel,
        sha256: computeFileSha256(binFull),
        buildProvenance: {
          repository: 'sosc/core',
          commitSha: 'localtest',
          workflowName: 'host-verification',
          buildTimestamp: new Date().toISOString(),
          toolchain: 'posix-sh',
          runnerOs: hostProfile.osName,
          hardwareValidation: 'VERIFIED_ON_HOST',
        },
      },
      signer
    );
    const reg = await engine.registerManifest(makeSignedManifest([entry], signer), 'test-operator');
    assert.equal(reg.accepted, true);

    const result = await engine.deployAndExecute({
      componentId: 'sosc.arch-probe',
      actorId: 'actor.executor',
      targetNodeId: hostProfile.hostname,
      targetProfile: hostProfile,
      executeAfterVerify: true,
      executionArgs: ['verified-arg'],
    });

    assert.equal(result.status, 'succeeded');
    assert.equal(result.executionMode, 'native');
    assert.equal(result.verification.checksumVerified, true);
    assert.equal(result.verification.signatureValid, true);
    assert.equal(result.verification.permissionAuthorized, true);
    assert.equal(result.verification.arbitrationGranted, true);
    assert.equal(result.executionResult?.executed, true);
    assert.equal(result.executionResult?.exitCode, 0);
    assert.match(result.executionResult?.stdout ?? '', /UMADE_NATIVE_OK:verified-arg/);
    assert.ok((result.executionResult?.durationMs ?? -1) >= 0);

    const audits = security.listAuditRecords();
    assert.ok(
      audits.some((a) => a.action === 'umade_deploy:sosc.arch-probe' && a.outcome === 'allowed')
    );
  });

  describe('UMADE REST API (/api/v1/umade/*) Operator Auth & Overview', () => {
    let server: http.Server;
    let baseUrl: string;
    let platform: SoSCPlatform;
    const apiTemp = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-umade-api-'));

    before(async () => {
      platform = new SoSCPlatform({
        storage: new FileSystemStorageAdapter(path.join(apiTemp, 'data')),
        workspaceRoot: path.join(apiTemp, 'workspace'),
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
    });

    after(async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await platform.close();
      fs.rmSync(apiTemp, { recursive: true, force: true });
    });

    it('exposes real host overview on GET /umade/overview and enforces operator auth on POST /umade/deploy', async () => {
      const ovRes = await fetch(`${baseUrl}/umade/overview`);
      assert.equal(ovRes.status, 200);
      const ov = (await ovRes.json()) as any;
      assert.equal(ov.schemaVersion, '1.0.0');
      assert.ok(ov.hostProfile?.cpuArch);
      assert.ok(Array.isArray(ov.supportedTargetsMatrix));
      assert.ok(ov.supportedTargetsMatrix.length >= 10);

      // Unauthenticated mutation must be rejected with 401
      const deployRes = await fetch(`${baseUrl}/umade/deploy`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ componentId: 'sosc.arch-probe' }),
      });
      assert.equal(deployRes.status, 401);
    });
  });
});
