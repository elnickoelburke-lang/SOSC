import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  checkUSICVersionCompatibility,
  createGenericRestServiceContract,
  createHostRuntimeContract,
  createWorkspaceInboxContract,
  validateUSICContract,
} from '../src/core/index.js';

describe('Domain 1: Universal System Interface Contract (USIC v1.0)', () => {
  it('validates all genuine reference contracts cleanly', () => {
    const host = createHostRuntimeContract();
    const inbox = createWorkspaceInboxContract();
    const rest = createGenericRestServiceContract('sys.rest.example', 'https://api.example.com');

    for (const contract of [host, inbox, rest]) {
      const result = validateUSICContract(contract);
      assert.equal(result.valid, true, `Expected valid contract for ${contract.systemId}: ${JSON.stringify(result.issues)}`);
      assert.equal(result.versionCompatible, true);
      assert.equal(result.issues.length, 0);
    }
  });

  it('strictly rejects simulated origins and invalid contracts', () => {
    const fakeOrigin = { ...createHostRuntimeContract(), origin: 'simulated' } as unknown;
    const resFake = validateUSICContract(fakeOrigin);
    assert.equal(resFake.valid, false);
    assert.ok(resFake.issues.some((i) => i.path.includes('origin')));

    const invalid = { systemId: 'bad', name: '' };
    const res = validateUSICContract(invalid);
    assert.equal(res.valid, false);
    assert.ok(res.issues.length > 0);
  });

  it('enforces major version compatibility and supports minor extensions', () => {
    const compatMinor = checkUSICVersionCompatibility('1.3.0');
    assert.equal(compatMinor.compatible, true);

    const incompatMajor = checkUSICVersionCompatibility('2.0.0');
    assert.equal(incompatMajor.compatible, false);

    const extended = createHostRuntimeContract();
    extended.extensions = {
      'org.vendor.audit': {
        namespace: 'org.vendor.audit',
        version: '1.0.0',
        data: { tier: 'standard', region: 'local' },
      },
    };
    const res = validateUSICContract(extended);
    assert.equal(res.valid, true);
  });

  it('rejects broken cross-field operation-to-capability references', () => {
    const broken = createWorkspaceInboxContract();
    broken.operations[0].capabilityId = 'cap.does.not.exist';
    const res = validateUSICContract(broken);
    assert.equal(res.valid, false);
    assert.ok(res.issues.some((i) => i.keyword === 'referentialIntegrity'));
  });
});
