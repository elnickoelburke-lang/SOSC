import assert from 'node:assert/strict';
import express from 'express';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { FileSystemStorageAdapter, SoSCPlatform } from '../src/core/index.js';
import { createApiRouter } from '../src/server/api.js';

describe('Backend REST API (/api/v1/*) Hardened Auth, 7-Layer OSI & Restart Persistence', () => {
  let server: http.Server;
  let baseUrl: string;
  let platform: SoSCPlatform;
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'sosc-api-test-'));
  const dataDir = path.join(tempRoot, 'data');
  const tempWorkspace = path.join(tempRoot, 'workspace');

  before(async () => {
    platform = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(dataDir),
      workspaceRoot: tempWorkspace,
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
    fs.rmSync(tempRoot, { recursive: true, force: true });
  });

  it('boots completely clean with 0 pre-seeded systems, removes /auth/session, and requires verified auth', async () => {
    const ovRes = await fetch(`${baseUrl}/overview`);
    assert.equal(ovRes.status, 200);
    const overview = (await ovRes.json()) as any;
    assert.equal(overview.counts.registeredSystems, 0);
    assert.equal(overview.counts.totalCapabilities, 0);
    assert.equal(overview.counts.activeConnectors, 0);

    // Removed unauthenticated session endpoint must NOT exist
    const legacySession = await fetch(`${baseUrl}/auth/session`, { method: 'POST' });
    assert.equal(legacySession.status, 404);

    // Auth status starts unclaimed and unauthenticated
    const statusRes = await fetch(`${baseUrl}/auth/status`);
    assert.equal(statusRes.status, 200);
    const status = (await statusRes.json()) as any;
    assert.equal(status.mode, 'unclaimed');
    assert.equal(status.authenticated, false);

    // Unauthenticated POST must return 401
    const unauth = await fetch(`${baseUrl}/discovery/local-host`, { method: 'POST' });
    assert.equal(unauth.status, 401);

    // Live 7-layer OSI stack endpoint must return all 7 layers
    const osiRes = await fetch(`${baseUrl}/communication/osi-stack`);
    assert.equal(osiRes.status, 200);
    const osiBody = (await osiRes.json()) as any;
    assert.equal(osiBody.layers.length, 7);

    // Settings endpoint must return real environment metadata
    const setRes = await fetch(`${baseUrl}/settings`);
    assert.equal(setRes.status, 200);
    const settingsBody = (await setRes.json()) as any;
    assert.equal(settingsBody.environment.hostname, os.hostname());
    assert.equal(settingsBody.environment.arch, os.arch());
  });

  it('enforces one-time claim lock, verified login/logout, real OSI message dispatch, orchestration, and restart persistence', async () => {
    // 1. Weak password rejected
    const weakRes = await fetch(`${baseUrl}/auth/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ operatorId: 'operator.admin', password: 'short' }),
    });
    assert.equal(weakRes.status, 400);

    // 2. First-run claim succeeds once
    const claimRes = await fetch(`${baseUrl}/auth/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ operatorId: 'operator.admin', password: 'StrongOperatorPassword!2026' }),
    });
    assert.equal(claimRes.status, 201);
    const claimed = (await claimRes.json()) as { token: string; operatorId: string };
    assert.equal(claimed.operatorId, 'operator.admin');

    // 3. Second claim attempt permanently locked (409)
    const secondClaim = await fetch(`${baseUrl}/auth/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ operatorId: 'attacker', password: 'AnotherPassword!2026' }),
    });
    assert.equal(secondClaim.status, 409);

    // 4. Logout invalidates token immediately
    const logoutRes = await fetch(`${baseUrl}/auth/logout`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${claimed.token}` },
    });
    assert.equal(logoutRes.status, 200);
    const postLogoutCheck = await fetch(`${baseUrl}/discovery/local-host`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${claimed.token}` },
    });
    assert.equal(postLogoutCheck.status, 401);

    // 5. Wrong password rejected with 401; valid password returns fresh token
    const badLogin = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ operatorId: 'operator.admin', password: 'WrongPassword!1234' }),
    });
    assert.equal(badLogin.status, 401);

    const loginRes = await fetch(`${baseUrl}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ operatorId: 'operator.admin', password: 'StrongOperatorPassword!2026' }),
    });
    assert.equal(loginRes.status, 200);
    const { token } = (await loginRes.json()) as { token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
    };

    // 6. Live host discovery & genuine connector registration
    const discRes = await fetch(`${baseUrl}/discovery/local-host`, {
      method: 'POST',
      headers: authHeaders,
      body: '{}',
    });
    assert.equal(discRes.status, 200);
    const disc = (await discRes.json()) as any;
    assert.equal(disc.mode, 'local_host');
    assert.equal(disc.probeSucceeded, true);

    const regHost = await fetch(`${baseUrl}/discovery/register`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ type: 'host_runtime' }),
    });
    assert.equal(regHost.status, 201);

    const regInbox = await fetch(`${baseUrl}/discovery/register`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ type: 'workspace_inbox' }),
    });
    assert.equal(regInbox.status, 201);

    // 7. Dispatch real messages over TCP (L4), UDP (L4), and WebSocket (L7) with Layer 6 gzip+json
    for (const transport of ['tcp', 'udp', 'websocket'] as const) {
      const sendRes = await fetch(`${baseUrl}/communication/send`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          plane: 'control',
          sourceSystemId: 'sys.host.linux-runtime',
          targetSystemId: 'sys.storage.workspace-inbox',
          messageType: 'capability_exchange',
          transport,
          presentationEncoding: 'gzip+json',
          payload: { check: transport },
        }),
      });
      assert.equal(sendRes.status, 201);
      const sent = (await sendRes.json()) as any;
      assert.equal(sent.receipt.status, 'acknowledged');
      assert.equal(sent.receipt.transport, transport);
      assert.equal(sent.receipt.presentationEncoding, 'gzip+json');
    }

    // 8. Stage file + switch hybrid mode to persist queue + execute real transfer plan
    const fileRes = await fetch(`${baseUrl}/workspace/files`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ fileName: 'api-check.txt', content: 'Genuine SoSC API file content' }),
    });
    assert.equal(fileRes.status, 201);

    const hybRes = await fetch(`${baseUrl}/hybrid/mode`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ localOnly: true }),
    });
    assert.equal(hybRes.status, 200);

    const planRes = await fetch(`${baseUrl}/orchestration/plans`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        title: 'Transfer api-check.txt from host exports to disk inbox',
        description: 'End-to-end real file transfer over HTTP API',
        preferredPlanner: 'deterministic',
        parameters: { fileName: 'api-check.txt' },
      }),
    });
    assert.equal(planRes.status, 201);
    const plan = (await planRes.json()) as any;
    assert.equal(plan.status, 'awaiting_approval');

    const appRes = await fetch(`${baseUrl}/orchestration/plans/${encodeURIComponent(plan.planId)}/approve`, {
      method: 'POST',
      headers: authHeaders,
      body: '{}',
    });
    assert.equal(appRes.status, 200);

    const execRes = await fetch(`${baseUrl}/orchestration/plans/${encodeURIComponent(plan.planId)}/execute`, {
      method: 'POST',
      headers: authHeaders,
      body: '{}',
    });
    assert.equal(execRes.status, 200);
    const executed = (await execRes.json()) as any;
    assert.equal(executed.status, 'verified');
    assert.equal(executed.verificationSummary?.verified, true);

    // 9. Restart persistence verification: second platform & sessionGuard against SAME dataDir
    const restartedPlatform = new SoSCPlatform({
      storage: new FileSystemStorageAdapter(dataDir),
      workspaceRoot: tempWorkspace,
    });
    await restartedPlatform.initialize();
    try {
      const { sessionGuard: restartedGuard } = createApiRouter(restartedPlatform, { passcodeOverride: '' });
      await restartedGuard.hydrate();

      // Claimed operator credential survived restart
      assert.equal(restartedGuard.getAuthMode(), 'claimed_password');
      const reLogin = await restartedGuard.authenticateOperator('operator.admin', 'StrongOperatorPassword!2026');
      assert.equal(reLogin.operatorId, 'operator.admin');

      // Registered connectors & desiredConnected survived restart
      const persistedConnectors = await restartedPlatform.connectors.listConnectors();
      assert.equal(persistedConnectors.length, 2);

      // Hybrid mode & queued offline mutation survived restart
      const persistedHybrid = restartedPlatform.hybrid.getState();
      assert.equal(persistedHybrid.mode, 'local_fallback');
      assert.ok(persistedHybrid.pendingSyncMutations.length >= 1);
    } finally {
      await restartedPlatform.close();
    }
  });
});
