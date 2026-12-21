import assert from 'node:assert/strict';
import test from 'node:test';
import {
  DACP_MAX_MANIFEST_BYTES,
  DACP_SCOPE,
  DACP_SPEC_VERSION,
  DacpNodeEngine,
  SoSCPlatform,
  answerDacpChallenge,
  createDacpKeyPair,
  createDiscoveryAdvertisement,
  createSignedArr,
  decodeArrTlv,
  decodeCapabilityManifestTlv,
  encodeArrTlv,
  encodeCapabilityManifestTlv,
  issueDacpChallenge,
  routeIntentDeterministically,
  shamirReconstructSecret,
  shamirSplitSecret,
  verifyDacpChallengeProof,
  verifyPhysicalTrustAnchor,
} from '../src/core/index.js';

function createSampleManifest(deviceId: string, seq = 1, now = Date.now()) {
  return {
    protocolVersion: DACP_SPEC_VERSION,
    deviceId,
    sequenceNumber: seq,
    expiresAtMs: now + 60_000,
    capabilities: [
      {
        capabilityCode: 0x0101, // Core tier: image capture
        tier: 'core' as const,
        requiredResourceMask: 0x0003,
        availableResourceMask: 0x0003,
        requiredPermissionMask: DACP_SCOPE.SENSING,
      },
      {
        capabilityCode: 0x2001, // Extended tier
        tier: 'extended' as const,
        requiredResourceMask: 0x0001,
        availableResourceMask: 0x0001,
        requiredPermissionMask: DACP_SCOPE.COMMUNICATION,
      },
      {
        capabilityCode: 0x9001, // Vendor tier
        tier: 'vendor' as const,
        requiredResourceMask: 0x0001,
        availableResourceMask: 0x0001,
        requiredPermissionMask: DACP_SCOPE.SENSING,
        vendorNamespace: 'com.vendor.optic',
      },
    ],
  };
}

test('DACP Tests 1 & 2: Unknown device discovery grants zero authority & invalid key challenge is rejected', () => {
  const receiver = new DacpNodeEngine({ label: 'sensor-node' });
  const stranger = createDacpKeyPair('stranger');

  // Test 1: Valid signed discovery advertisement over Bluetooth does NOT grant authority
  const adv = createDiscoveryAdvertisement(stranger, createSampleManifest(stranger.deviceId, 1), 'bluetooth');
  const advRes = receiver.receiveDiscoveryAdvertisement(adv);
  assert.equal(advRes.accepted, true);

  // Stale/replayed advertisement with same sequence number must be rejected
  const replayAdv = receiver.receiveDiscoveryAdvertisement(adv);
  assert.equal(replayAdv.accepted, false);

  // Discovery alone grants ZERO authority (Invariant 1)
  const opAuth = receiver.authorizeLocalOperation({
    actorPublicKeyId: stranger.publicKeyId,
    requiredScope: DACP_SCOPE.SENSING,
  });
  assert.equal(opAuth.allowed, false);

  // Test 2: Invalid key challenge proof is rejected
  const challenge = issueDacpChallenge(15_000);
  const forgedProof = answerDacpChallenge(stranger, challenge);
  const impostor = createDacpKeyPair('impostor');
  const badKeyProof = { ...forgedProof, publicKeyPem: impostor.publicKeyPem };
  const badCheck = verifyDacpChallengeProof(challenge, badKeyProof);
  assert.equal(badCheck.valid, false);
  const nodeReject = receiver.verifyPeerIdentity(challenge, badKeyProof);
  assert.equal(nodeReject.verified, false);

  // Valid challenge succeeds for identity ONLY — still zero authority (Invariant 2)
  const goodCheck = receiver.verifyPeerIdentity(challenge, forgedProof);
  assert.equal(goodCheck.verified, true);
  assert.equal(
    receiver.authorizeLocalOperation({
      actorPublicKeyId: stranger.publicKeyId,
      requiredScope: DACP_SCOPE.SENSING,
    }).allowed,
    false
  );
});

test('DACP Test 3: Relayed pairing attempt (NFC/audio alone or high RTT) is rejected', () => {
  const receiver = new DacpNodeEngine({ label: 'lock-node' });
  const owner = createDacpKeyPair('owner-phone');
  const challenge = issueDacpChallenge();
  assert.equal(receiver.verifyPeerIdentity(challenge, answerDacpChallenge(owner, challenge)).verified, true);

  // NFC tap alone without human-perceptible out-of-band confirmation -> rejected
  const nfcAlone = verifyPhysicalTrustAnchor({
    method: 'nfc_tap',
    measuredRoundTripMs: 8,
    humanConfirmedOutOfBand: false,
    confirmationCodeMatched: false,
  });
  assert.equal(nfcAlone.trusted, false);
  assert.equal(nfcAlone.relaySuspected, true);

  // Audio proximity with relayed RTT > 40ms -> rejected even if confirmation claimed
  const audioRelayed = receiver.establishPhysicalTrust(owner.deviceId, {
    method: 'audio_proximity',
    measuredRoundTripMs: 120,
    humanConfirmedOutOfBand: true,
    confirmationCodeMatched: true,
  });
  assert.equal(audioRelayed.trusted, false);
  assert.equal(audioRelayed.relaySuspected, true);

  // Legitimate physical button + human confirmation -> accepted
  const legit = receiver.establishPhysicalTrust(owner.deviceId, {
    method: 'physical_button',
    measuredRoundTripMs: 12,
    humanConfirmedOutOfBand: true,
    confirmationCodeMatched: true,
  });
  assert.equal(legit.trusted, true);
  assert.equal(legit.relaySuspected, false);
});

test('DACP Test 4: Malformed/oversized/vendor-override TLV manifests rejected; unknown optional extensions safely ignored', () => {
  const now = Date.now();
  const base = createSampleManifest('dacp:cam:01', 7, now);

  // Valid manifest with unknown optional TLV tag 0x9A (>= 0x80) decodes cleanly and safely ignores extension
  const encoded = encodeCapabilityManifestTlv({
    ...base,
    optionalExtensions: [{ tag: 0x9a, value: Buffer.from('future-telemetry-hint', 'utf8') }],
  });
  assert.ok(encoded.length <= DACP_MAX_MANIFEST_BYTES);
  const decoded = decodeCapabilityManifestTlv(encoded);
  assert.equal(decoded.valid, true);
  assert.equal(decoded.manifest?.capabilities.length, 3);
  assert.deepEqual(decoded.ignoredOptionalTags, [0x9a]);

  // Truncated buffer rejected
  assert.equal(decodeCapabilityManifestTlv(encoded.subarray(0, 12)).valid, false);

  // Unknown mandatory TLV tag (< 0x80) rejected fail-closed
  const unknownMandatory = Buffer.concat([encoded, Buffer.from([0x42, 0x00, 0x02, 0xaa, 0xbb])]);
  assert.equal(decodeCapabilityManifestTlv(unknownMandatory).valid, false);

  // Oversized manifest rejected
  const oversized = Buffer.alloc(DACP_MAX_MANIFEST_BYTES + 16, 0x01);
  oversized.write('DCMV', 0, 'ascii');
  oversized[4] = DACP_SPEC_VERSION;
  assert.equal(decodeCapabilityManifestTlv(oversized).valid, false);

  // Vendor extension attempting to redefine Core code (0x0101) rejected
  assert.throws(() =>
    encodeCapabilityManifestTlv({
      ...base,
      capabilities: [
        {
          capabilityCode: 0x0101,
          tier: 'vendor',
          requiredResourceMask: 1,
          availableResourceMask: 1,
          requiredPermissionMask: DACP_SCOPE.SENSING,
          vendorNamespace: 'evil.override',
        },
      ],
    })
  );
});

test('DACP Test 5: Deterministic routing & fail-closed rejection on conflicting state snapshots', () => {
  const now = Date.now();
  const intent = {
    intentId: 'intent_capture_01',
    requiredCapabilityCode: 0x0101,
    requiredPermissionScope: DACP_SCOPE.SENSING,
    priority: 80,
    expiresAtMs: now + 30_000,
    stateEpoch: 4,
  };

  const snapA = {
    deviceId: 'dev.alpha',
    stateEpoch: 4,
    snapshotVersion: 2,
    snapshotDigest: 'a'.repeat(64),
    capturedAtMs: now - 1000,
    expiresAtMs: now + 30_000,
    hasCapability: true,
    permissionAuthorized: true,
    resourcesAvailable: true,
    deviceAvailable: true,
    linkQualityPct: 85,
    energyLevelPct: 90,
    latencyMs: 15,
  };
  const snapB = {
    deviceId: 'dev.beta',
    stateEpoch: 4,
    snapshotVersion: 2,
    snapshotDigest: 'b'.repeat(64),
    capturedAtMs: now - 1000,
    expiresAtMs: now + 30_000,
    hasCapability: true,
    permissionAuthorized: true,
    resourcesAvailable: true,
    deviceAvailable: true,
    linkQualityPct: 85,
    energyLevelPct: 90,
    latencyMs: 15, // exact tie -> deterministic lexicographical tie-break selects dev.alpha
  };

  // Identical inputs in any order yield identical deterministic winner
  const r1 = routeIntentDeterministically(intent, [snapA, snapB], now);
  const r2 = routeIntentDeterministically(intent, [snapB, snapA], now);
  assert.equal(r1.decided, true);
  assert.equal(r1.selectedDeviceId, 'dev.alpha');
  assert.deepEqual(r1.rankedCandidates, r2.rankedCandidates);

  // Conflicting snapshots for same device/epoch/version MUST fail closed (no arbitrary fallback winner)
  const conflictingSnapA = { ...snapA, snapshotDigest: 'f'.repeat(64), linkQualityPct: 20 };
  const conflict = routeIntentDeterministically(intent, [snapA, conflictingSnapA, snapB], now);
  assert.equal(conflict.decided, false);
  assert.equal(conflict.failedClosed, true);
  assert.equal(conflict.conflictDetected, true);
  assert.equal(conflict.selectedDeviceId, undefined);
});

test('DACP Tests 6, 7, 9, 13 & 14: Delegation depth=1, ARR TLV without Affected Device ID, Interrupt-Driven Scoped vs Global Revocation, Offline Admin Resilience & Zero Inherited Authority', async () => {
  const device = new DacpNodeEngine({ label: 'actuator-node' });
  const owner = createDacpKeyPair('owner');
  const admin = createDacpKeyPair('admin-phone');
  const autonomous = createDacpKeyPair('edge-drone');
  const subTarget = createDacpKeyPair('sub-node');
  const unfamiliarThirdDevice = createDacpKeyPair('third-stranger');

  // Establish owner through Phase 2 + Phase 3 + Phase 4
  const ch = issueDacpChallenge();
  assert.equal(device.verifyPeerIdentity(ch, answerDacpChallenge(owner, ch)).verified, true);
  assert.equal(
    device.establishPhysicalTrust(owner.deviceId, {
      method: 'physical_button',
      measuredRoundTripMs: 5,
      humanConfirmedOutOfBand: true,
      confirmationCodeMatched: true,
    }).trusted,
    true
  );
  device.establishOwnerAuthority(owner);

  // Owner grants depth=1 authority to admin (Sensing + Actuation + Administrative)
  const adminGrant = device.grantAuthority({
    issuerPublicKeyId: owner.publicKeyId,
    recipientDeviceId: admin.deviceId,
    recipientPublicKeyId: admin.publicKeyId,
    role: 'administrator',
    scopeBitmask: DACP_SCOPE.SENSING | DACP_SCOPE.ACTUATION | DACP_SCOPE.ADMINISTRATIVE,
  });
  assert.equal(adminGrant.granted, true);
  assert.equal(adminGrant.grant?.delegationDepth, 1);

  // Owner also directly grants autonomous device Sensing + Actuation at depth=1
  const autoGrant = device.grantAuthority({
    issuerPublicKeyId: owner.publicKeyId,
    recipientDeviceId: autonomous.deviceId,
    recipientPublicKeyId: autonomous.publicKeyId,
    role: 'autonomous_device',
    scopeBitmask: DACP_SCOPE.SENSING | DACP_SCOPE.ACTUATION | DACP_SCOPE.ADMINISTRATIVE,
  });
  assert.equal(autoGrant.granted, true);

  // Test 6: Delegation depth exceeded (depth 2 attempt by delegated device) MUST be rejected
  const subDelegation = device.grantAuthority({
    issuerPublicKeyId: autonomous.publicKeyId,
    recipientDeviceId: subTarget.deviceId,
    recipientPublicKeyId: subTarget.publicKeyId,
    role: 'operator',
    scopeBitmask: DACP_SCOPE.SENSING,
  });
  assert.equal(subDelegation.granted, false);
  assert.match(subDelegation.reason ?? '', /Delegation depth exceeded/i);

  // Test 13: Administrator disconnected — previously authorized local autonomous grants retain local offline operation
  assert.equal(
    device.authorizeLocalOperation({
      actorPublicKeyId: autonomous.publicKeyId,
      requiredScope: DACP_SCOPE.SENSING,
    }).allowed,
    true
  );

  // Test 14: Unfamiliar third device receives ZERO inherited authority
  assert.equal(
    device.authorizeLocalOperation({
      actorPublicKeyId: unfamiliarThirdDevice.publicKeyId,
      requiredScope: DACP_SCOPE.SENSING,
    }).allowed,
    false
  );

  // Register two pending intents for admin: one ACTUATION, one SENSING
  device.registerPendingIntent({
    intentId: 'intent_actuate_1',
    actorPublicKeyId: admin.publicKeyId,
    requiredScope: DACP_SCOPE.ACTUATION,
    status: 'pending',
  });
  device.registerPendingIntent({
    intentId: 'intent_sense_1',
    actorPublicKeyId: admin.publicKeyId,
    requiredScope: DACP_SCOPE.SENSING,
    status: 'pending',
  });

  // Scoped ARR revoking ONLY ACTUATION (no Affected Device ID field needed!) + TLV round-trip check
  const head0 = device.getLedgerHead();
  const scopedArr = createSignedArr(owner, {
    revokedPublicKeyId: admin.publicKeyId,
    authorityScopeBitmask: DACP_SCOPE.ACTUATION,
    sequenceNumber: head0.sequenceNumber + 1,
    previousHashHex: head0.checkpointHashHex,
    reasonCode: 0x0102,
  });
  const arrWire = encodeArrTlv(scopedArr);
  const arrDecoded = decodeArrTlv(arrWire);
  assert.equal(arrDecoded.valid, true);
  assert.equal(arrDecoded.record?.recordHashHex, scopedArr.recordHashHex);
  assert.equal('affectedDeviceId' in (arrDecoded.record as object), false);

  const scopedApply = await device.applyRevocationRecord(arrDecoded.record!);
  assert.equal(scopedApply.accepted, true);
  assert.deepEqual(scopedApply.cancelledIntentIds, ['intent_actuate_1']);
  // Scoped revocation must NOT invalidate unrelated SENSING intent or SENSING authority!
  assert.equal(device.getPendingIntent('intent_actuate_1')?.status, 'cancelled_by_revocation');
  assert.equal(device.getPendingIntent('intent_sense_1')?.status, 'pending');
  assert.equal(
    device.authorizeLocalOperation({ actorPublicKeyId: admin.publicKeyId, requiredScope: DACP_SCOPE.ACTUATION }).allowed,
    false
  );
  assert.equal(
    device.authorizeLocalOperation({ actorPublicKeyId: admin.publicKeyId, requiredScope: DACP_SCOPE.SENSING }).allowed,
    true
  );

  // Test 9: Replayed / duplicate ARR rejected
  const replayRes = await device.applyRevocationRecord(scopedArr);
  assert.equal(replayRes.accepted, false);
  assert.equal(replayRes.duplicate, true);

  // Test 7: Compromised administrator globally revoked independently of compromised admin
  const head1 = device.getLedgerHead();
  const globalArr = createSignedArr(owner, {
    revokedPublicKeyId: admin.publicKeyId,
    authorityScopeBitmask: DACP_SCOPE.GLOBAL_IDENTITY,
    sequenceNumber: head1.sequenceNumber + 1,
    previousHashHex: head1.checkpointHashHex,
    reasonCode: 0x0901,
  });
  const globalApply = await device.applyRevocationRecord(globalArr);
  assert.equal(globalApply.accepted, true);
  assert.deepEqual(globalApply.cancelledIntentIds, ['intent_sense_1']);
  assert.equal(
    device.authorizeLocalOperation({ actorPublicKeyId: admin.publicKeyId, requiredScope: DACP_SCOPE.SENSING }).allowed,
    false
  );
});

test('DACP Tests 8, 10 & 12: Offline returning device pull catch-up, conflicting ledger histories -> uncertain_authority fail-closed, offline coordination', async () => {
  const peerA = new DacpNodeEngine({ label: 'peer-a', maxOfflineStaleWindowMs: 5_000 });
  const peerB = new DacpNodeEngine({ label: 'peer-b', maxOfflineStaleWindowMs: 5_000 });
  const owner = createDacpKeyPair('owner');
  const operator = createDacpKeyPair('operator');

  for (const node of [peerA, peerB]) {
    const ch = issueDacpChallenge();
    node.verifyPeerIdentity(ch, answerDacpChallenge(owner, ch));
    node.establishPhysicalTrust(owner.deviceId, {
      method: 'physical_button',
      measuredRoundTripMs: 4,
      humanConfirmedOutOfBand: true,
      confirmationCodeMatched: true,
    });
    node.establishOwnerAuthority(owner);
    node.grantAuthority({
      issuerPublicKeyId: owner.publicKeyId,
      recipientDeviceId: operator.deviceId,
      recipientPublicKeyId: operator.publicKeyId,
      role: 'operator',
      scopeBitmask: DACP_SCOPE.ACTUATION | DACP_SCOPE.SENSING,
    });
  }

  // Test 12: Offline local coordination succeeds within freshness window without internet
  const now = Date.now();
  assert.equal(
    peerB.authorizeLocalOperation({
      actorPublicKeyId: operator.publicKeyId,
      requiredScope: DACP_SCOPE.ACTUATION,
      highRisk: true,
      nowMs: now,
    }).allowed,
    true
  );

  // Peer A records 2 ARRs while Peer B is disconnected for an extended period
  const arr1 = createSignedArr(owner, {
    revokedPublicKeyId: 'revoked-key-temp-1',
    authorityScopeBitmask: DACP_SCOPE.SENSING,
    sequenceNumber: 1,
    previousHashHex: '0'.repeat(64),
    reasonCode: 0x0101,
  });
  assert.equal((await peerA.applyRevocationRecord(arr1)).accepted, true);

  const arr2 = createSignedArr(owner, {
    revokedPublicKeyId: operator.publicKeyId,
    authorityScopeBitmask: DACP_SCOPE.ACTUATION,
    sequenceNumber: 2,
    previousHashHex: arr1.recordHashHex,
    reasonCode: 0x0102,
  });
  assert.equal((await peerA.applyRevocationRecord(arr2)).accepted, true);

  // Test 8: Returning offline device (beyond maxOfflineStaleWindowMs) MUST refuse high-risk ops until pull catch-up
  const laterMs = now + 20_000;
  const staleCheck = peerB.authorizeLocalOperation({
    actorPublicKeyId: operator.publicKeyId,
    requiredScope: DACP_SCOPE.ACTUATION,
    highRisk: true,
    nowMs: laterMs,
  });
  assert.equal(staleCheck.allowed, false);
  assert.match(staleCheck.reason, /pull catch-up required/i);

  // Paginated pull catch-up from Peer A (pageSize = 1)
  let cursor = peerB.getLedgerHead().sequenceNumber;
  let pulledCount = 0;
  while (true) {
    const page = peerA.pullRevocationLedger({ afterSequence: cursor, pageSize: 1 });
    for (const rec of page.records) {
      const applied = await peerB.applyRevocationRecord(rec);
      assert.equal(applied.accepted, true);
      cursor = rec.sequenceNumber;
      pulledCount++;
    }
    if (!page.hasMore) break;
  }
  assert.equal(pulledCount, 2);

  // Operator's ACTUATION authority is now revoked on Peer B after catch-up
  assert.equal(
    peerB.authorizeLocalOperation({
      actorPublicKeyId: operator.publicKeyId,
      requiredScope: DACP_SCOPE.ACTUATION,
      highRisk: true,
    }).allowed,
    false
  );

  // Test 10: Conflicting ledger history at same sequence number (seq 2) triggers uncertain_authority fail-closed
  const conflictingArr2 = createSignedArr(owner, {
    revokedPublicKeyId: 'different-target-key',
    authorityScopeBitmask: DACP_SCOPE.COMMUNICATION,
    sequenceNumber: 2,
    previousHashHex: arr1.recordHashHex,
    reasonCode: 0x0999,
  });
  const conflictRes = await peerB.applyRevocationRecord(conflictingArr2);
  assert.equal(conflictRes.accepted, false);
  assert.equal(conflictRes.conflictRaised, true);
  assert.equal(peerB.isAuthorityUncertain().uncertain, true);

  // Even unrelated SENSING operation is now blocked fail-closed until administrator resolves conflict
  const blockedByConflict = peerB.authorizeLocalOperation({
    actorPublicKeyId: operator.publicKeyId,
    requiredScope: DACP_SCOPE.SENSING,
  });
  assert.equal(blockedByConflict.allowed, false);
  assert.match(blockedByConflict.reason, /uncertain authority/i);
});

test('DACP Test 11 & Invariant 12: Shamir GF(256) threshold recovery, single share compromise protection, conflicting ceremony lock, and permanent revocation on re-enrolment', async () => {
  // Pure cryptographic GF(256) Shamir split/reconstruct verification
  const rawSecret = Buffer.from('0123456789abcdef0123456789abcdef', 'hex');
  const rawShares = shamirSplitSecret(rawSecret, 2, ['custodian.hw-key', 'custodian.vault', 'custodian.trusted-peer'], 1);
  assert.equal(rawShares.length, 3);
  // Single share cannot reconstruct
  assert.throws(() => shamirReconstructSecret([rawShares[0]!]), /at least 2/i);
  // Any 2-of-3 distinct shares reconstruct exact secret
  assert.equal(shamirReconstructSecret([rawShares[0]!, rawShares[2]!]).equals(rawSecret), true);
  assert.equal(shamirReconstructSecret([rawShares[1]!, rawShares[2]!]).equals(rawSecret), true);

  // End-to-end SoSCPlatform integration with URAL interrupt reclamation
  const platform = new SoSCPlatform();
  await platform.initialize();
  try {
    const oldAdmin = createDacpKeyPair('compromised-admin');
    const replacementAdmin = createDacpKeyPair('fresh-admin');

    // Grant active URAL lease to oldAdmin's publicKeyId to verify interrupt-driven lease reclamation!
    const leaseRes = await platform.arbitrator.requestLease({
      resourceKey: 'hw:sensor-bus-01',
      ownerSystemId: 'sys.sensor',
      requesterSystemId: oldAdmin.publicKeyId,
      mode: 'exclusive',
      priority: 80,
      ttlSeconds: 300,
      purpose: 'DACP interrupt reclamation test',
    });
    assert.equal(leaseRes.granted, true);
    assert.equal(platform.arbitrator.isLeaseActive(leaseRes.lease!.leaseId), true);

    // Provision 2-of-3 independent custodians
    const provisioned = platform.dacp.provisionThresholdRecovery(2, [
      'custodian.offline-paper',
      'custodian.hardware-token',
      'custodian.family-node',
    ]);
    assert.equal(provisioned.shares.length, 3);

    // Start ceremony A
    const startA = platform.dacp.startRecoveryCeremony('ceremony_001', oldAdmin.publicKeyId);
    assert.equal(startA.started, true);

    // Conflicting concurrent ceremony B must be blocked!
    const startB = platform.dacp.startRecoveryCeremony('ceremony_conflict', oldAdmin.publicKeyId);
    assert.equal(startB.started, false);
    assert.match(startB.reason, /Conflicting recovery ceremony blocked/i);

    // Submit 1 compromised share -> MUST NOT complete recovery
    const sub1 = await platform.dacp.submitRecoveryShare('ceremony_001', provisioned.shares[0]!);
    assert.equal(sub1.accepted, true);
    assert.equal(sub1.recovered, false);

    // Duplicate submission of same custodian share -> MUST be rejected
    const dup = await platform.dacp.submitRecoveryShare('ceremony_001', provisioned.shares[0]!);
    assert.equal(dup.accepted, false);

    // Submit 2nd independent share -> quorum reached, global ARR applied, URAL lease reclaimed!
    const sub2 = await platform.dacp.submitRecoveryShare('ceremony_001', provisioned.shares[2]!);
    assert.equal(sub2.accepted, true);
    assert.equal(sub2.recovered, true);
    assert.ok(sub2.revocationRecord);
    assert.equal(platform.dacp.getPhase(), 'phase8_re_enrolment');

    // Interrupt-driven revocation immediately reclaimed oldAdmin's active URAL lease!
    assert.equal(platform.arbitrator.isLeaseActive(leaseRes.lease!.leaseId), false);

    // Invariant 12: Phase 8 re-enrolment MUST reject old revoked administrator credentials
    const badReEnroll = platform.dacp.reEnrollAdministrator(oldAdmin);
    assert.equal(badReEnroll.enrolled, false);
    assert.match(badReEnroll.reason, /permanently revoked/i);

    // Fresh administrator enrolls cleanly
    const goodReEnroll = platform.dacp.reEnrollAdministrator(replacementAdmin);
    assert.equal(goodReEnroll.enrolled, true);
    assert.equal(platform.dacp.getPhase(), 'phase6_operational_execution');
  } finally {
    await platform.close();
  }
});
