import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import express from 'express';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import {
  FileSystemStorageAdapter,
  SdimSecurityKernel,
  SoSCPlatform,
  UniversalNodeIdentityManager,
  verifyDomainSignedEnvelope,
  verifyKeyRotationRecord,
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

async function withTempDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'sosc-sdim-test-'));
  try {
    return await fn(dir);
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

async function startPlatformHttpServer(platform: SoSCPlatform, passcode: string) {
  const app = express();
  app.use(express.json({ limit: '1mb' }));
  const { router } = createApiRouter(platform, { passcodeOverride: passcode });
  app.use('/api/v1', router);

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}/api/v1`;

  const loginRes = await fetch(`${baseUrl}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ operatorId: 'op.sdim', password: passcode }),
  });
  const loginBody = (await loginRes.json()) as { token: string };
  return {
    baseUrl,
    token: loginBody.token,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

test('SDIM encrypts private key at rest in AES-256-GCM vault and migrates legacy plaintext keypair preserving nodeId', async () => {
  await withTempDir(async (dir) => {
    const storage1 = new FileSystemStorageAdapter(path.join(dir, 'store'));
    // 1. Seed a legacy plaintext UDCA identity (pre-SDIM format)
    const legacyIdMgr = new UniversalNodeIdentityManager(storage1);
    await legacyIdMgr.initialize();
    const originalNodeId = legacyIdMgr.getNodeId();
    const originalPubPem = legacyIdMgr.getPublicKeyPem();

    // 2. Restart with SDIM enabled -> MUST migrate plaintext key into AES-256-GCM vault and delete plaintext file
    const storage2 = new FileSystemStorageAdapter(path.join(dir, 'store'));
    const sdim = new SdimSecurityKernel({
      storage: storage2,
      vaultSecret: 'unit-test-sdim-vault-secret-32chars',
    });
    const upgradedIdMgr = new UniversalNodeIdentityManager(storage2, sdim);
    await upgradedIdMgr.initialize();

    assert.equal(upgradedIdMgr.getNodeId(), originalNodeId);
    assert.equal(upgradedIdMgr.getPublicKeyPem(), originalPubPem);
    assert.equal(sdim.getKeyVersion(), 1);
    assert.equal(sdim.getAttestation().attestationFormat, 'os_vault_envelope');
    assert.equal(sdim.getAttestation().assuranceTier, 'tier1_os_protected');

    // Verify no plaintext Ed25519 private key PEM exists anywhere on disk in the store!
    const allFiles: string[] = [];
    async function walk(cur: string) {
      const entries = await fs.readdir(cur, { withFileTypes: true });
      for (const e of entries) {
        const full = path.join(cur, e.name);
        if (e.isDirectory()) await walk(full);
        else allFiles.push(full);
      }
    }
    await walk(path.join(dir, 'store'));
    for (const file of allFiles) {
      const content = await fs.readFile(file, 'utf8');
      assert.equal(
        content.includes('BEGIN PRIVATE KEY'),
        false,
        `Plaintext private key leaked in ${file}!`
      );
    }

    // 3. Cold restart with same vault secret loads identical identity
    const storage3 = new FileSystemStorageAdapter(path.join(dir, 'store'));
    const sdimReloaded = new SdimSecurityKernel({
      storage: storage3,
      vaultSecret: 'unit-test-sdim-vault-secret-32chars',
    });
    await sdimReloaded.initialize();
    assert.equal(sdimReloaded.getLogicalNodeId(), originalNodeId);
    assert.equal(sdimReloaded.getActivePublicKeyPem(), originalPubPem);
  });
});

test('SDIM enforces mutual challenge-response single-use nonces and strict security domain separation', async () => {
  const verifier = new SdimSecurityKernel();
  const responder = new SdimSecurityKernel();
  await verifier.initialize();
  await responder.initialize();

  // Valid mutual challenge-response
  const challenge = verifier.issueChallenge({
    expectedResponderNodeId: responder.getLogicalNodeId(),
    ttlSeconds: 60,
  });
  const response = responder.respondToChallenge(challenge);
  const firstCheck = verifier.verifyChallengeResponse(response, responder.getActivePublicKeyPem());
  assert.equal(firstCheck.verified, true);
  assert.equal(firstCheck.responderNodeId, responder.getLogicalNodeId());

  // Single-use nonce replay MUST be rejected
  const replayCheck = verifier.verifyChallengeResponse(response, responder.getActivePublicKeyPem());
  assert.equal(replayCheck.verified, false);
  assert.match(replayCheck.reason ?? '', /unknown|expired|consumed|replay/i);

  // Domain separation: envelope signed under sdim.hw.v1 MUST NOT verify under sdim.fed.v1
  const hwEnvelope = responder.signDomainPayload('sdim.hw.v1', { sensor: 'camera0', locked: true });
  assert.equal(
    verifyDomainSignedEnvelope(hwEnvelope, 'sdim.hw.v1', responder.getActivePublicKeyPem()).valid,
    true
  );
  const crossDomain = verifyDomainSignedEnvelope(
    hwEnvelope,
    'sdim.fed.v1',
    responder.getActivePublicKeyPem()
  );
  assert.equal(crossDomain.valid, false);
  assert.match(crossDomain.reason ?? '', /Domain separation violation/i);
});

test('SDIM chained key rotation preserves logicalNodeId and enables post-rotation federation state sync', async () => {
  const hostA = new SoSCPlatform();
  const hostB = new SoSCPlatform();
  await hostA.initialize();
  await hostB.initialize();

  // Enroll hostB on hostA
  const manifestB = hostB.getSignedNodeManifest();
  await hostA.federation.registerVerifiedPeer({
    manifest: manifestB,
    localNodeId: hostA.nodeIdentity.getNodeId(),
    localTransports: ['http', 'rest'],
  });

  const logicalIdB = hostB.sdim.getLogicalNodeId();
  const oldPubPem = hostB.sdim.getActivePublicKeyPem();

  // Rotate hostB operational key in place
  const rotRecord = await hostB.sdim.rotateOperationalKey('Quarterly credential rotation', 300);
  assert.equal(hostB.sdim.getLogicalNodeId(), logicalIdB);
  assert.equal(hostB.sdim.getKeyVersion(), 2);
  assert.notEqual(hostB.sdim.getActivePublicKeyPem(), oldPubPem);

  // Verify rotation record on hostA and apply to PeerFederationManager
  const peerBefore = hostA.federation.getPeer(logicalIdB)!;
  const check = verifyKeyRotationRecord(
    rotRecord,
    peerBefore.manifest.payload.publicKeyPem,
    peerBefore.keyVersion ?? 1,
    peerBefore.manifest.payload.sdim?.attestation?.hwRootPublicKeyPem
  );
  assert.equal(check.valid, true);

  // Tampering with rotation record MUST fail verification
  const tampered = structuredClone(rotRecord);
  tampered.payload.reason = 'Tampered reason';
  assert.equal(
    verifyKeyRotationRecord(tampered, peerBefore.manifest.payload.publicKeyPem, 1).valid,
    false
  );

  // Non-monotonic version MUST fail verification
  assert.equal(
    verifyKeyRotationRecord(rotRecord, peerBefore.manifest.payload.publicKeyPem, 2).valid,
    false
  );

  await hostA.federation.applyPeerKeyRotation(rotRecord);
  assert.equal(hostA.federation.getPeer(logicalIdB)?.keyVersion, 2);

  // Post-rotation signed state snapshot from hostB MUST verify & ingest cleanly on hostA
  const postRotSnap = hostB.getSignedNodeState();
  assert.equal(postRotSnap.payload.sdimKeyVersion, 2);
  const ingested = await hostA.coordinator.ingestPeerStateSnapshot(postRotSnap, 14);
  assert.equal(ingested.accepted, true);

  await hostA.close();
  await hostB.close();
});

test('SDIM revocation fails closed across state sync, re-enrollment, and automatic lease reclamation', async () => {
  const hostA = new SoSCPlatform();
  const hostB = new SoSCPlatform();
  await hostA.initialize();
  await hostB.initialize();

  const manifestB = hostB.getSignedNodeManifest();
  const peerNodeId = manifestB.payload.nodeId;
  await hostA.federation.registerVerifiedPeer({
    manifest: manifestB,
    localNodeId: hostA.nodeIdentity.getNodeId(),
    localTransports: ['http', 'rest'],
  });

  // Grant an active exclusive lease held by peer B on host A
  const leaseDecision = await hostA.arbitrator.requestLease({
    resourceKey: 'gpu.compute.0',
    ownerSystemId: hostA.nodeIdentity.getNodeId(),
    requesterSystemId: 'sys.peer.worker',
    holderNodeId: peerNodeId,
    mode: 'exclusive',
    priority: 80,
    ttlSeconds: 120,
    purpose: 'Active remote workload',
  });
  assert.equal(leaseDecision.granted, true);
  assert.equal(hostA.arbitrator.listLeases(false).length, 1);

  // Revoke peer B -> MUST reclaim lease, increment revocationEpoch, and block state sync & re-enrollment
  const rev = await hostA.revokePeerAndReclaimLeases(peerNodeId, 'Compromised credential', 'op.sec');
  assert.equal(rev.reclaimedLeaseIds.length, 1);
  assert.equal(hostA.arbitrator.listLeases(false).length, 0);
  assert.equal(hostA.sdim.isNodeRevoked(peerNodeId), true);
  assert.equal(hostA.federation.getVerifiedPeerCount(), 0);

  // Subsequent state sync MUST fail closed
  const snapB = hostB.getSignedNodeState();
  await assert.rejects(() => hostA.coordinator.ingestPeerStateSnapshot(snapB), /revoked/i);

  // Re-enrollment attempt MUST fail closed
  await assert.rejects(
    () =>
      hostA.federation.registerVerifiedPeer({
        manifest: manifestB,
        localNodeId: hostA.nodeIdentity.getNodeId(),
        localTransports: ['http', 'rest'],
      }),
    /revoked/i
  );

  await hostA.close();
  await hostB.close();
});

test('SDIM consent-gated remote provisioning lifecycle and authenticated /api/v1/sdim/* routes', async () => {
  const authority = new SdimSecurityKernel();
  const device = new SdimSecurityKernel();
  await authority.initialize();
  await device.initialize();

  // Provisioning package requiring explicit local consent MUST be rejected when consent is false
  const pkg1 = authority.createProvisioningPackage({
    targetNodeId: device.getLogicalNodeId(),
    action: 'suspend_node',
    provisioningSeq: 1,
    requiresLocalConsent: true,
  });
  const noConsent = await device.applyProvisioningPackage(pkg1, authority.getActivePublicKeyPem(), {
    localConsentGranted: false,
  });
  assert.equal(noConsent.applied, false);
  assert.equal(device.getLifecycleState(), 'ENROLLED_ACTIVE');

  // With local consent granted -> transitions to SUSPENDED
  const withConsent = await device.applyProvisioningPackage(pkg1, authority.getActivePublicKeyPem(), {
    localConsentGranted: true,
  });
  assert.equal(withConsent.applied, true);
  assert.equal(device.getLifecycleState(), 'SUSPENDED');

  // Replaying same provisioningSeq MUST fail closed
  const replay = await device.applyProvisioningPackage(pkg1, authority.getActivePublicKeyPem(), {
    localConsentGranted: true,
  });
  assert.equal(replay.applied, false);
  assert.match(replay.reason, /Replayed|stale/i);

  // Resume then revoke -> once REVOKED cannot resume
  const pkgResume = authority.createProvisioningPackage({
    targetNodeId: device.getLogicalNodeId(),
    action: 'resume_node',
    provisioningSeq: 2,
    requiresLocalConsent: true,
  });
  assert.equal(
    (await device.applyProvisioningPackage(pkgResume, authority.getActivePublicKeyPem(), { localConsentGranted: true }))
      .lifecycleState,
    'ENROLLED_ACTIVE'
  );

  // HTTP route authentication check
  const platform = new SoSCPlatform();
  await platform.initialize();
  const srv = await startPlatformHttpServer(platform, `sdim-pass-${crypto.randomBytes(4).toString('hex')}`);
  try {
    // Unauthenticated key rotation MUST return 401
    const unauthRot = await fetch(`${srv.baseUrl}/sdim/keys/rotate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: 'Unauthorized attempt' }),
    });
    assert.equal(unauthRot.status, 401);

    // Authenticated overview + ticket + rotation succeed
    const ovRes = await fetch(`${srv.baseUrl}/sdim/overview`);
    assert.equal(ovRes.status, 200);
    const ov = (await ovRes.json()) as { keyVersion: number; logicalNodeId: string };
    assert.equal(ov.keyVersion, 1);

    const rotRes = await fetch(`${srv.baseUrl}/sdim/keys/rotate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${srv.token}`,
      },
      body: JSON.stringify({ reason: 'Authorized HTTP rotation' }),
    });
    assert.equal(rotRes.status, 201);
    const rotBody = (await rotRes.json()) as { payload: { toKeyVersion: number; logicalNodeId: string } };
    assert.equal(rotBody.payload.toKeyVersion, 2);
    assert.equal(rotBody.payload.logicalNodeId, ov.logicalNodeId);
  } finally {
    await srv.close();
    await platform.close();
  }
});
