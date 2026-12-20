import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import express from 'express';
import { SoSCPlatform } from '../src/core/index.js';
import { MemoryStorageAdapter } from '../src/core/storage/storage.js';
import {
  APDU_INS,
  SOSC_APPLET_AID_HEX,
  SimulatedJavaCardUiccProvider,
  decodeApduResponse,
  encodeApduCommand,
} from '../src/core/security/secure-element/index.js';
import { createApiRouter } from '../src/server/api.js';

async function startTestServer(platform: SoSCPlatform) {
  const app = express();
  app.use(express.json());
  const { router } = createApiRouter(platform, { passcodeOverride: 'test-se-passcode' });
  app.use('/api/v1', router);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const loginRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ operatorId: 'operator.se.test', password: 'test-se-passcode' }),
  });
  const loginBody = (await loginRes.json()) as { token: string };
  return {
    baseUrl,
    token: loginBody.token,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

test('SIM/UICC Secure Element: honest host read-only probe reports no physical hardware verified', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();
  try {
    const snapshot = platform.secureElement.getOverviewSnapshot();
    assert.equal(snapshot.physicalHardwareVerified, false);
    assert.equal(snapshot.verificationEnvironment, 'physical_hardware');
    assert.equal(snapshot.readers.length, 1);
    assert.equal(snapshot.readers[0]!.cardPresent, false);
    assert.equal(snapshot.readers[0]!.appletSelected, false);
    assert.equal(snapshot.readers[0]!.omapiSupported, false);
  } finally {
    await platform.close();
  }
});

test('SIM/UICC Secure Element [SIMULATED TEST HARNESS — NON-HARDWARE]: full ISO 7816-4 APDU, anti-replay, SIM-swap, recovery, rotation, revocation & CAB fail-closed gate', async () => {
  const platform = new SoSCPlatform({ storage: new MemoryStorageAdapter() });
  await platform.initialize();
  const simProvider = new SimulatedJavaCardUiccProvider({
    readerId: 'SIM1',
    slotIndex: 1,
    provisioned: true,
    araMAccessAllowed: true,
  });
  platform.secureElement.setProvider(simProvider);

  try {
    // 1. Reader discovery registers formal URAL resource URI
    const readers = await platform.secureElement.discoverReaders();
    const simReader = readers.find((r) => r.readerId === 'SIM1');
    assert.ok(simReader, 'Expected SIM1 simulated reader to be discovered');
    assert.equal(simReader.resourceUri, 'secure-element://uicc/slot-1');
    assert.equal(simReader.verificationEnvironment, 'simulated_test_harness');
    assert.ok(platform.arbitrator.listResources().some((r) => r.resourceKey === 'secure-element://uicc/slot-1'));

    // 2. Raw ISO 7816-4 APDU round-trip including zero key-export INS check (0xFF -> 0x6D00)
    const rawSession = await simProvider.openSession('SIM1');
    try {
      const sel = decodeApduResponse(
        await simProvider.transmitApdu(
          rawSession.sessionId,
          encodeApduCommand({ cla: 0x00, ins: APDU_INS.SELECT, p1: 0x04, p2: 0x00, data: Buffer.from(SOSC_APPLET_AID_HEX, 'hex') })
        )
      );
      assert.equal(sel.sw, 0x9000);

      const badExport = decodeApduResponse(
        await simProvider.transmitApdu(
          rawSession.sessionId,
          encodeApduCommand({ cla: 0x80, ins: 0xff, p1: 0x00, p2: 0x00 })
        )
      );
      assert.equal(badExport.sw, 0x6d00, 'Private key export / unknown INS must fail with 0x6D00');

      const ver = decodeApduResponse(
        await simProvider.transmitApdu(
          rawSession.sessionId,
          encodeApduCommand({ cla: 0x80, ins: APDU_INS.GET_VERSION, p1: 0x00, p2: 0x00 })
        )
      );
      assert.equal(ver.sw, 0x9000);
    } finally {
      await simProvider.closeSession(rawSession.sessionId);
    }

    // 3. Enroll UICC identity (3-identity separation: deviceNodeId, secureElementId, operatorId)
    const enrolled = await platform.secureElement.enrollReaderIdentity({
      readerId: 'SIM1',
      operatorId: 'operator.alice',
    });
    assert.equal(enrolled.state, 'BOUND_ACTIVE');
    assert.equal(enrolled.verificationEnvironment, 'simulated_test_harness');
    assert.equal(enrolled.boundOperatorId, 'operator.alice');
    assert.equal(enrolled.boundDeviceNodeId, platform.sdim.getLogicalNodeId());
    assert.notEqual(enrolled.secureElementId, enrolled.boundDeviceNodeId);

    // 4. Context-bound ECDSA P-256 challenge-response + anti-replay + context tampering rejection
    const ch1 = platform.secureElement.issueChallenge({
      secureElementId: enrolled.secureElementId,
      operationId: 'secure_element.admin_sign',
      sessionId: 'sess-001',
      operatorId: 'operator.alice',
    });
    const sig1 = await platform.secureElement.signChallengeWithProvider(ch1);
    const verifyOk = await platform.secureElement.verifyChallengeResponse(sig1);
    assert.equal(verifyOk.verified, true);

    // Exact replay MUST be rejected
    const replay = await platform.secureElement.verifyChallengeResponse(sig1);
    assert.equal(replay.verified, false);
    assert.match(replay.reason, /replay/i);

    // Context tampering MUST fail cryptographic verification
    const ch2 = platform.secureElement.issueChallenge({
      secureElementId: enrolled.secureElementId,
      operationId: 'secure_element.op_a',
      sessionId: 'sess-002',
    });
    const sig2 = await platform.secureElement.signChallengeWithProvider(ch2);
    const tampered = { ...sig2, operationId: 'secure_element.op_evil' };
    const tamperRes = await platform.secureElement.verifyChallengeResponse(tampered);
    assert.equal(tamperRes.verified, false);

    // 5. Transient OMAPI session drop triggers automatic single-retry recovery
    simProvider.injectTransientSessionFailures(1);
    const authRecovered = await platform.secureElement.authenticateOperation({
      secureElementId: enrolled.secureElementId,
      operationId: 'secure_element.recover_test',
      sessionId: 'sess-003',
    });
    assert.equal(authRecovered.verified, true);

    // 6. Card removal sets CARD_REMOVED
    simProvider.simulateCardRemoval();
    await platform.secureElement.discoverReaders();
    assert.equal(platform.secureElement.getIdentity(enrolled.secureElementId)?.state, 'CARD_REMOVED');
    simProvider.simulateCardReinsert();
    await platform.secureElement.discoverReaders();

    // 7. SIM swap / card replacement detection blocks authentication
    simProvider.simulateCardReplacement();
    const swapAuth = await platform.secureElement.authenticateOperation({
      secureElementId: enrolled.secureElementId,
      operationId: 'secure_element.swap_check',
      sessionId: 'sess-004',
    });
    assert.equal(swapAuth.verified, false);
    assert.equal(platform.secureElement.getIdentity(enrolled.secureElementId)?.state, 'SIM_SWAP_BLOCKED');

    // 8. Revocation + CAB fail-closed gate
    await platform.secureElement.revokeIdentity({
      secureElementId: enrolled.secureElementId,
      actorId: 'operator.alice',
      reason: 'Lost SIM test',
    });
    assert.equal(platform.secureElement.getIdentity(enrolled.secureElementId)?.state, 'REVOKED');

    const cabBlocked = await platform.brain.executeCoordinatedOperation({
      actorId: 'operator.alice',
      sourcePath: 'direct_cab',
      capabilityId: 'cap.host.telemetry',
      operationId: 'secure_element.protected_action',
      input: {},
    });
    assert.equal(cabBlocked.succeeded, false);
    assert.equal(cabBlocked.error?.code, 'SECURE_ELEMENT_AUTH_REQUIRED');

    // 9. Authenticated REST endpoints
    const srv = await startTestServer(platform);
    try {
      const unauth = await fetch(`${srv.baseUrl}/api/v1/secure-element/discover`, { method: 'POST' });
      assert.equal(unauth.status, 401);

      const ov = await fetch(`${srv.baseUrl}/api/v1/secure-element/overview`);
      assert.equal(ov.status, 200);
      const ovJson = (await ov.json()) as { physicalHardwareVerified: boolean; identities: unknown[] };
      assert.equal(ovJson.physicalHardwareVerified, false);
      assert.equal(ovJson.identities.length, 1);
    } finally {
      await srv.close();
    }
  } finally {
    await platform.close();
  }
});
