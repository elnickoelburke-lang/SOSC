import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  CapabilityRegistry,
  createHostRuntimeContract,
  createWorkspaceInboxContract,
  MemoryStorageAdapter,
} from '../src/core/index.js';

describe('Domain 3: Universal Capability Discovery and Registry', () => {
  it('registers systems without falsely marking capabilities VERIFIED until verified', async () => {
    const registry = new CapabilityRegistry(new MemoryStorageAdapter(), 3600);
    const host = createHostRuntimeContract();
    const inbox = createWorkspaceInboxContract();

    const r1 = await registry.registerSystem(host, { connected: true });
    assert.equal(r1.isUpdate, false);
    assert.ok(r1.capabilities.length > 0);
    // Registration alone must NEVER grant VERIFIED status
    for (const cap of r1.capabilities) {
      assert.notEqual(cap.verificationStatus, 'VERIFIED');
      assert.equal(cap.verificationStatus, 'AVAILABLE');
    }

    const r2 = await registry.registerSystem(inbox, { connected: false });
    assert.equal(r2.capabilities[0].verificationStatus, 'UNAVAILABLE');

    const schemaOnly = createWorkspaceInboxContract('sys.storage.schema-only');
    schemaOnly.endpoints[0].uri = 'local://storage/sys.storage.schema-only';
    schemaOnly.operationalState = 'initializing';
    const r3 = await registry.registerSystem(schemaOnly);
    assert.equal(r3.capabilities[0].verificationStatus, 'DECLARED');

    // Promote via explicit verification
    const promoted = await registry.setCapabilityVerificationStatus(
      host.systemId,
      'cap.host.telemetry',
      'VERIFIED',
      'live_connector_probe',
      'Verified live node:os telemetry response'
    );
    assert.equal(promoted.verificationStatus, 'VERIFIED');
    assert.ok(promoted.verifiedAt);

    // Search by capabilityId
    const found = registry.searchSystems({ capabilityId: 'cap.workspace.file.export' });
    assert.equal(found.length, 1);
    assert.equal(found[0].systemId, host.systemId);
  });

  it('rejects duplicate endpoint registrations and sweeps expired TTLs', async () => {
    const registry = new CapabilityRegistry(new MemoryStorageAdapter(), 1);
    const host1 = createHostRuntimeContract('sys.host.one');
    await registry.registerSystem(host1);

    // Same endpoint URI under a different systemId must be rejected
    const duplicate = createHostRuntimeContract('sys.host.two');
    duplicate.endpoints[0].uri = host1.endpoints[0].uri;
    await assert.rejects(() => registry.registerSystem(duplicate), /Duplicate endpoint/);

    // Force TTL expiration and verify sweep
    const expiredHost = createWorkspaceInboxContract('sys.inbox.expiring');
    await registry.registerSystem(expiredHost, { ttlSeconds: -5 });
    const swept = await registry.sweepExpiredRegistrations();
    assert.ok(swept.includes('sys.inbox.expiring'));
    assert.equal(registry.listSystems(false).some((s) => s.systemId === 'sys.inbox.expiring'), false);
  });
});
