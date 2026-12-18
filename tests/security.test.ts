import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MemoryStorageAdapter, SecurityEngine } from '../src/core/index.js';

describe('Domain 5: Identity, Security and Trust', () => {
  it('enforces least-privilege authorization, explicit approval, immediate revocation, and audit logging', async () => {
    const security = new SecurityEngine(new MemoryStorageAdapter(), 'test-signing-secret-123');

    const subject = await security.registerIdentity('sys.orchestrator', 'Core Orchestrator', 'local_host', 'verified');
    await security.registerIdentity('sys.storage.workspace-inbox', 'Local Disk Archive Inbox', 'local_host', 'provisional');

    // Authenticate subject
    const auth = await security.authenticateSystem('sys.orchestrator', subject.issuedSecret, 300);
    assert.equal(auth.authenticated, true);
    assert.ok(auth.token);

    // Registration alone must NOT grant access
    const deniedBefore = await security.authorize({
      subjectSystemId: 'sys.orchestrator',
      targetSystemId: 'sys.storage.workspace-inbox',
      capabilityId: 'cap.workspace.file.receive',
      operationId: 'op.inbox.file.receive',
      requiredScopes: ['workspace.inbox.write'],
      sessionToken: auth.token,
    });
    assert.equal(deniedBefore.allowed, false);
    assert.ok(deniedBefore.missingScopes.includes('workspace.inbox.write'));

    // Create explicit permission request & approve it
    const req = await security.requestPermission({
      subjectSystemId: 'sys.orchestrator',
      targetSystemId: 'sys.storage.workspace-inbox',
      capabilityId: 'cap.workspace.file.receive',
      requestedScopes: ['workspace.inbox.write'],
      justification: 'Verified workspace disk transfer',
      requestedBy: 'operator.test',
    });
    assert.equal(req.status, 'pending');

    const { grant } = await security.approvePermissionRequest(req.requestId, 'operator.admin', 'Approved for test');
    assert.equal(grant.status, 'active');

    // Now authorized
    const allowed = await security.authorize({
      subjectSystemId: 'sys.orchestrator',
      targetSystemId: 'sys.storage.workspace-inbox',
      capabilityId: 'cap.workspace.file.receive',
      operationId: 'op.inbox.file.receive',
      requiredScopes: ['workspace.inbox.write'],
      sessionToken: auth.token,
    });
    assert.equal(allowed.allowed, true);
    assert.ok(allowed.auditRecordId);

    // Revoke immediately and confirm access is denied again
    await security.revokeGrant(grant.grantId, 'operator.admin', 'Completed');
    const deniedAfter = await security.authorize({
      subjectSystemId: 'sys.orchestrator',
      targetSystemId: 'sys.storage.workspace-inbox',
      capabilityId: 'cap.workspace.file.receive',
      operationId: 'op.inbox.file.receive',
      requiredScopes: ['workspace.inbox.write'],
      sessionToken: auth.token,
    });
    assert.equal(deniedAfter.allowed, false);

    // Audit trail recorded all events
    const audits = security.listAuditRecords(50);
    assert.ok(audits.some((a) => a.category === 'authorization_check' && a.outcome === 'denied'));
    assert.ok(audits.some((a) => a.category === 'authorization_check' && a.outcome === 'allowed'));
    assert.ok(audits.some((a) => a.action === 'revoke_permission_grant'));
  });
});
