import assert from 'node:assert/strict';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  FileSystemStorageAdapter,
  MemoryStorageAdapter,
  ORCHESTRATOR_SYSTEM_ID,
  SoSCPlatform,
  UMADE_CAPABILITY_ID,
  UMADE_SYSTEM_ID,
} from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

async function startAuthServer(platform: SoSCPlatform, passcode: string) {
  const app = express();
  app.use(express.json());
  const { router, sessionGuard } = createApiRouter(platform, { passcodeOverride: passcode });
  await sessionGuard.hydrate();
  app.use('/api/v1', router);

  const server = await new Promise<http.Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  const baseUrl = `http://127.0.0.1:${port}/api/v1`;

  const loginRes = await fetch(`${baseUrl}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: passcode }),
  });
  assert.equal(loginRes.status, 200);
  const { token } = (await loginRes.json()) as { token: string };

  return {
    baseUrl,
    token,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe('5-Obligation Authority, SSRF, UECTE Accuracy, Cleanup & Restart Persistence Proof Suite', () => {
  it('1. Blocks unauthorized CommunicationBus operation invocation while allowing pure data-plane messages', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-proof-bus-'));
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'ws'),
    });
    await platform.initialize();
    await platform.registerConnectorByType('external_sdk');

    const srv = await startAuthServer(platform, 'ProofBus!2026');
    try {
      // Direct CommunicationBus operation invocation WITHOUT SecurityEngine grant MUST fail closed
      const unauthOp = await fetch(`${srv.baseUrl}/communication/send`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${srv.token}` },
        body: JSON.stringify({
          plane: 'control',
          sourceSystemId: 'sys.unauthorized.caller',
          targetSystemId: 'sys.sdk.text-processor-01',
          messageType: 'operational_instruction',
          payload: {
            operationId: 'op.sdk.normalize',
            input: { text: 'bypass attempt' },
          },
        }),
      });
      const unauthBody = (await unauthOp.json()) as any;
      assert.equal(unauthBody.receipt?.status, 'failed');
      assert.match(String(unauthBody.receipt?.error?.message ?? ''), /PERMISSION_DENIED/);

      // Pure data-plane note (no operationId) is acknowledged without invoking connector operations
      const pureData = await fetch(`${srv.baseUrl}/communication/send`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${srv.token}` },
        body: JSON.stringify({
          plane: 'data',
          sourceSystemId: ORCHESTRATOR_SYSTEM_ID,
          targetSystemId: 'sys.sdk.text-processor-01',
          payloadType: 'everyday.shared_note',
          payload: { title: 'Hello', message: 'Pure note' },
        }),
      });
      assert.equal(pureData.status, 201);
      const pureBody = (await pureData.json()) as any;
      assert.ok(pureBody.receipt?.status === 'delivered' || pureBody.receipt?.status === 'acknowledged');
      assert.equal(pureBody.receipt?.responsePayload?.deliveredDataPayload, true);

      // Unauthenticated GET /security must redact sensitive audit details
      const unauthSec = await fetch(`${srv.baseUrl}/security`);
      assert.equal(unauthSec.status, 200);
      const unauthSecBody = (await unauthSec.json()) as any;
      if (Array.isArray(unauthSecBody.audits) && unauthSecBody.audits.length > 0) {
        assert.equal(unauthSecBody.audits[0].redacted, true);
        assert.equal(unauthSecBody.audits[0].detail, undefined);
      }

      // Authenticated GET /security receives full audit details
      const authSec = await fetch(`${srv.baseUrl}/security`, {
        headers: { Authorization: `Bearer ${srv.token}` },
      });
      assert.equal(authSec.status, 200);
      const authSecBody = (await authSec.json()) as any;
      assert.ok(Array.isArray(authSecBody.audits) && authSecBody.audits.length > 0);
      assert.equal(authSecBody.audits[0].redacted, undefined);
    } finally {
      await srv.close();
      await platform.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('2. Enforces per-peer capability grants on POST /udca/federation/execute-step and blocks after revocation', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-proof-fed-'));
    const nodeA = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'a'),
      allowPrivateLanFederation: true,
    });
    const nodeB = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'b'),
      allowPrivateLanFederation: true,
    });
    await Promise.all([nodeA.initialize(), nodeB.initialize()]);
    await nodeB.registerConnectorByType('external_sdk');
    await nodeB.verifyCapability('sys.sdk.text-processor-01', 'cap.text.normalize');

    const srvB = await startAuthServer(nodeB, 'ProofFedB!2026');
    try {
      await nodeB.federation.registerVerifiedPeer({
        manifest: nodeA.getSignedNodeManifest(),
        localNodeId: nodeB.nodeIdentity.getNodeId(),
        localTransports: ['http'],
      });

      const makeEnvelope = (nonce: string) =>
        nodeA.sdim.signDomainPayload('sdim.fed.v1', {
          requestId: `req_${nonce}`,
          correlationId: `corr_${nonce}`,
          initiatorNodeId: nodeA.nodeIdentity.getNodeId(),
          targetNodeId: nodeB.nodeIdentity.getNodeId(),
          targetSystemId: 'sys.sdk.text-processor-01',
          capabilityId: 'cap.text.normalize',
          operationId: 'op.sdk.normalize',
          input: { text: '  hello peer  ' },
          plane: 'control' as const,
          priority: 50,
          issuedAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
          nonce,
        });

      // Step A: Signed enrolled peer WITHOUT explicit capability grant MUST be rejected with HTTP 403
      const deniedRes = await fetch(`${srvB.baseUrl}/udca/federation/execute-step`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ envelope: makeEnvelope('nonce-ungranted-1') }),
      });
      assert.equal(deniedRes.status, 403);
      const deniedBody = (await deniedRes.json()) as any;
      assert.equal(deniedBody.error?.code, 'PERMISSION_DENIED');

      // Step B: Register verified peer identity + grant explicit data:transform scope -> HTTP 200
      const peerSubject = `peer:${nodeA.nodeIdentity.getNodeId()}`;
      await nodeB.security.registerIdentity(peerSubject, 'Peer Node A', 'remote_network', 'verified');
      const perm = await nodeB.security.requestPermission({
        subjectSystemId: peerSubject,
        targetSystemId: 'sys.sdk.text-processor-01',
        capabilityId: 'cap.text.normalize',
        requestedScopes: ['data:transform'],
        justification: 'Authorized federated execution proof',
        requestedBy: 'operator.admin',
      });
      await nodeB.security.approvePermissionRequest(perm.requestId, 'operator.admin', 'Approved');

      const allowedRes = await fetch(`${srvB.baseUrl}/udca/federation/execute-step`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ envelope: makeEnvelope('nonce-granted-2') }),
      });
      assert.equal(allowedRes.status, 200);
      const allowedBody = (await allowedRes.json()) as any;
      assert.equal(allowedBody.succeeded, true);
      assert.equal(allowedBody.output?.normalized, 'hello peer');

      // Step C: Revoke peer -> subsequent signed call MUST fail closed (HTTP 403)
      await nodeB.revokePeerAndReclaimLeases(nodeA.nodeIdentity.getNodeId(), 'Compromised peer proof');
      const revokedRes = await fetch(`${srvB.baseUrl}/udca/federation/execute-step`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ envelope: makeEnvelope('nonce-revoked-3') }),
      });
      assert.equal(revokedRes.status, 403);
    } finally {
      await srvB.close();
      await Promise.all([nodeA.close(), nodeB.close()]);
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('3. Blocks SSRF to cloud metadata (169.254.169.254) in DeviceSessionConnector and UECTE, and enforces peer accelerator eligibility', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-proof-ssrf-'));
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'ws'),
      allowPrivateLanFederation: true,
    });
    const peerPlatform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'peer'),
      allowPrivateLanFederation: true,
    });
    await Promise.all([platform.initialize(), peerPlatform.initialize()]);

    try {
      // A. DeviceSessionConnector udca_peer_http MUST block link-local cloud metadata even with allowPrivateLanFederation: true
      const ssrfConn = await platform.connectDiscoveredDevice({
        systemId: 'sys.ssrf.metadata-attempt',
        name: 'Metadata Attempt',
        transportKind: 'udca_peer_http',
        endpointUri: 'http://169.254.169.254/latest/meta-data',
      });
      assert.equal(ssrfConn.session.sessionVerified, false);
      assert.match(ssrfConn.session.sessionNote, /blocked|metadata|link-local/i);

      // B. UECTE planner MUST NOT mark a remote peer eligible when requiredAccelerator ('gpu_nvidia') is not advertised
      const peerManifest = peerPlatform.getSignedNodeManifest();
      const enrolled = await platform.federation.registerVerifiedPeer({
        manifest: peerManifest,
        localNodeId: platform.nodeIdentity.getNodeId(),
        localTransports: ['http'],
        endpointUrl: 'http://169.254.169.254',
      });

      const gpuPlan = platform.uecte.planExecution({
        componentId: 'sosc.worker.cuda-job',
        requiredAccelerator: 'gpu_nvidia',
        allowRemotePeers: true,
      });
      const remoteCandidate = gpuPlan.allEvaluatedPaths.find(
        (p) => p.pathKind === 'remote_peer_delegation' && p.targetPeerNodeId === enrolled.nodeId
      );
      assert.ok(remoteCandidate);
      assert.equal(remoteCandidate.eligible, false);
      assert.equal(remoteCandidate.factors.acceleratorMatch, 0);
      assert.equal(remoteCandidate.compositeScore, 0);

      // C. UECTE delegateToAuthorizedPeer MUST block SSRF to 169.254.169.254 even when actor has uecte:delegate_remote permission
      await platform.security.registerIdentity('op.uecte', 'UECTE Op', 'local_host', 'verified');
      const perm = await platform.security.requestPermission({
        subjectSystemId: 'op.uecte',
        targetSystemId: UMADE_SYSTEM_ID,
        capabilityId: UMADE_CAPABILITY_ID,
        requestedScopes: ['uecte:delegate_remote'],
        justification: 'SSRF test',
        requestedBy: 'operator.admin',
      });
      await platform.security.approvePermissionRequest(perm.requestId, 'operator.admin', 'Approved');

      const ssrfDelegation = await platform.uecte.delegateToAuthorizedPeer({
        componentId: 'sosc.worker.ssrf',
        targetPeerNodeId: enrolled.nodeId,
        actorId: 'op.uecte',
      });
      assert.equal(ssrfDelegation.status, 'failed');
      assert.match(ssrfDelegation.reason, /blocked|metadata|link-local/i);
    } finally {
      await Promise.all([platform.close(), peerPlatform.close()]);
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('4. Reclaims URAL leases & records audit on DELETE /registry/systems/:systemId, rate-limits /sdim/auth/challenge, and runs real supervisor recovery', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-proof-cleanup-'));
    const platform = new SoSCPlatform({
      storage: new MemoryStorageAdapter(),
      workspaceRoot: path.join(tempDir, 'ws'),
      allowPrivateLanFederation: true,
    });
    await platform.initialize();
    await platform.registerConnectorByType('external_sdk');

    const srv = await startAuthServer(platform, 'ProofClean!2026');
    try {
      // Acquire an active URAL lease on sys.sdk.text-processor-01
      const leaseRes = await platform.arbitrator.requestLease({
        resourceKey: 'cap:sys.sdk.text-processor-01:cap.text.normalize',
        ownerSystemId: 'sys.sdk.text-processor-01',
        requesterSystemId: 'tester.cleanup',
        holderNodeId: platform.nodeIdentity.getNodeId(),
        mode: 'exclusive',
        priority: 50,
        ttlSeconds: 120,
        purpose: 'Cleanup test lease',
      });
      assert.equal(leaseRes.granted, true);

      // DELETE /registry/systems/sys.sdk.text-processor-01 must reclaim the lease and audit cleanup
      const delRes = await fetch(`${srv.baseUrl}/registry/systems/sys.sdk.text-processor-01`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${srv.token}` },
      });
      assert.equal(delRes.status, 200);
      const delBody = (await delRes.json()) as any;
      assert.ok(delBody.reclaimedLeasesCount >= 1);
      assert.equal(
        platform.arbitrator.listLeases(false).filter((l) => l.resourceKey.startsWith('cap:sys.sdk.text-processor-01:')).length,
        0
      );
      assert.ok(
        platform.security.listAuditRecords(20).some((a) => a.action === 'unregister_system_cleanup')
      );

      // Supervisor proposal for a missing device must NOT falsely claim 'executed' on approval
      platform.eventBus.publish({
        source: 'connector',
        type: 'device_unavailable',
        severity: 'warning',
        subjectId: 'sys.nonexistent.ghost',
        summary: 'Ghost device offline',
      });
      await platform.supervisor.runCycle('ghost_device_check');
      const ghostProp = platform.supervisor
        .getStatusSnapshot()
        .proposals.find((p) => p.targetRef === 'sys.nonexistent.ghost' && p.status === 'pending_operator_approval');
      assert.ok(ghostProp);
      const resolvedGhost = await platform.supervisor.resolveProposal(
        ghostProp.proposalId,
        'approve',
        'operator.admin'
      );
      assert.equal(resolvedGhost.status, 'approved');
      assert.match(resolvedGhost.resolutionNote ?? '', /no active connector/i);

      // Rate-limit check on POST /sdim/auth/challenge (limit 30/min -> 31st returns 429)
      let got429 = false;
      for (let i = 0; i < 32; i++) {
        const chRes = await fetch(`${srv.baseUrl}/sdim/auth/challenge`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ttlSeconds: 30 }),
        });
        if (chRes.status === 429) {
          got429 = true;
          break;
        }
      }
      assert.equal(got429, true, 'POST /sdim/auth/challenge must enforce per-IP rate limiting');
    } finally {
      await srv.close();
      await platform.close();
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('5. Persists DeviceSessionConnector, Supervisor traces, EventBus events, and UECTE delegations across full SoSCPlatform restart', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-proof-restart-'));
    const storeDir = path.join(tempDir, 'store');
    const wsDir = path.join(tempDir, 'ws');

    const tcpServer = net.createServer((socket) => {
      socket.on('data', (chunk) => socket.write(`OK:${chunk.toString('utf8').trim()}\r\n`));
    });
    await new Promise<void>((resolve) => tcpServer.listen(0, '127.0.0.1', () => resolve()));
    const tcpPort = (tcpServer.address() as net.AddressInfo).port;

    try {
      // Boot 1: connect real TCP device session, run supervisor cycle, publish event, record UECTE delegation
      const p1 = new SoSCPlatform({
        storage: new FileSystemStorageAdapter(storeDir),
        workspaceRoot: wsDir,
        allowPrivateLanFederation: true,
      });
      await p1.initialize();

      const conn = await p1.connectDiscoveredDevice({
        systemId: 'sys.tcp.persist-01',
        name: 'Persistent TCP Sensor',
        transportKind: 'tcp_socket',
        endpointUri: `tcp://127.0.0.1:${tcpPort}`,
      });
      assert.equal(conn.session.sessionVerified, true);

      p1.eventBus.publish({
        source: 'discovery',
        type: 'device_discovered',
        severity: 'info',
        subjectId: 'sys.tcp.persist-01',
        summary: 'Restart persistence beacon event',
      });
      const cycle = await p1.supervisor.runCycle('pre_restart_cycle');
      assert.ok(cycle.cycleId);

      const delRecord = await p1.uecte.delegateToAuthorizedPeer({
        componentId: 'sosc.worker.persist-test',
        targetPeerNodeId: 'node.untrusted.persist-check',
        actorId: 'operator.admin',
      });
      assert.equal(delRecord.status, 'rejected_untrusted_peer');

      await p1.close();

      // Boot 2: fresh SoSCPlatform over the same FileSystemStorageAdapter
      const p2 = new SoSCPlatform({
        storage: new FileSystemStorageAdapter(storeDir),
        workspaceRoot: wsDir,
        allowPrivateLanFederation: true,
      });
      await p2.initialize();

      try {
        // 1. DeviceSessionConnector rehydrated and connected
        const rehydratedConn = p2.connectors.getConnectorBySystemId('sys.tcp.persist-01');
        assert.ok(rehydratedConn, 'DeviceSessionConnector must rehydrate after restart');
        assert.equal(rehydratedConn.getStatus(), 'connected');

        // 2. Supervisor traces persisted
        const supSnap = p2.supervisor.getStatusSnapshot();
        assert.ok(
          supSnap.recentTraces.some((t) => t.cycleId === cycle.cycleId),
          'Supervisor recentTraces must persist across restart'
        );

        // 3. EventBus recent events persisted
        const recentEvents = p2.eventBus.listRecent(50);
        assert.ok(
          recentEvents.some((e) => e.summary === 'Restart persistence beacon event'),
          'EventBus recent events must persist across restart'
        );

        // 4. UECTE delegations persisted
        const delegations = p2.uecte.listDelegations(20);
        assert.ok(
          delegations.some((d) => d.delegationId === delRecord.delegationId),
          'UECTE delegations must persist across restart'
        );
      } finally {
        await p2.close();
      }
    } finally {
      await new Promise<void>((resolve) => tcpServer.close(() => resolve()));
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });
});
