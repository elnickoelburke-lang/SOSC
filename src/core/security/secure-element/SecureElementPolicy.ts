import { SecureElementIdentityRecord } from './SecureElementIdentity.js';
import { SecureElementReaderDescriptor, SecureElementVerificationEnvironment } from './SecureElementProvider.js';

export interface SecureElementPolicyRule {
  policyId: string;
  operationPattern: string; // exact operationId or prefix with '*'
  requireHardwareBackedAuth: boolean;
  allowSimulatedInTests: boolean;
  maxChallengeAgeSeconds: number;
  requireDeviceBindingMatch: boolean;
  description: string;
}

export interface SecureElementPolicyDecision {
  allowed: boolean;
  failClosed: boolean;
  matchedPolicyId?: string;
  verificationEnvironment?: SecureElementVerificationEnvironment;
  reason: string;
  checkedAt: string;
}

export const DEFAULT_SECURE_ELEMENT_POLICIES: SecureElementPolicyRule[] = [
  {
    policyId: 'se.pol.key_rotation',
    operationPattern: 'eac.sdim.rotate_key',
    requireHardwareBackedAuth: false, // Enabled per-operator opt-in when UICC is provisioned
    allowSimulatedInTests: true,
    maxChallengeAgeSeconds: 120,
    requireDeviceBindingMatch: true,
    description: 'Hardware-backed UICC challenge-response gate for SDIM operational key rotation.',
  },
  {
    policyId: 'se.pol.peer_revocation',
    operationPattern: 'eac.sdim.revoke_peer',
    requireHardwareBackedAuth: false,
    allowSimulatedInTests: true,
    maxChallengeAgeSeconds: 120,
    requireDeviceBindingMatch: true,
    description: 'Hardware-backed UICC challenge-response gate for peer revocation commands.',
  },
  {
    policyId: 'se.pol.critical_hardware',
    operationPattern: 'secure_element.*',
    requireHardwareBackedAuth: true,
    allowSimulatedInTests: true,
    maxChallengeAgeSeconds: 60,
    requireDeviceBindingMatch: true,
    description: 'All explicit secure-element-protected operations fail closed without verified UICC challenge-response.',
  },
];

/**
 * Deterministic fail-closed policy evaluator for SIM/UICC hardware-backed authentication.
 * SAIE predictions or operator shortcuts can NEVER bypass this policy gate.
 */
export class SecureElementPolicyEngine {
  private policies = new Map<string, SecureElementPolicyRule>();

  constructor(initialPolicies: SecureElementPolicyRule[] = DEFAULT_SECURE_ELEMENT_POLICIES) {
    for (const p of initialPolicies) {
      this.policies.set(p.policyId, { ...p });
    }
  }

  listPolicies(): SecureElementPolicyRule[] {
    return Array.from(this.policies.values()).map((p) => ({ ...p }));
  }

  upsertPolicy(rule: SecureElementPolicyRule): SecureElementPolicyRule {
    const normalized: SecureElementPolicyRule = {
      ...rule,
      maxChallengeAgeSeconds: Math.max(15, Math.min(3600, Math.round(rule.maxChallengeAgeSeconds || 60))),
    };
    this.policies.set(normalized.policyId, normalized);
    return { ...normalized };
  }

  findMatchingPolicy(operationId: string): SecureElementPolicyRule | null {
    for (const rule of this.policies.values()) {
      if (rule.operationPattern === operationId) return rule;
      if (rule.operationPattern.endsWith('*')) {
        const prefix = rule.operationPattern.slice(0, -1);
        if (operationId.startsWith(prefix)) return rule;
      }
    }
    return null;
  }

  evaluateOperationRequirement(params: {
    operationId: string;
    deviceNodeId: string;
    requireHardwareBackedExplicit?: boolean;
    identity?: SecureElementIdentityRecord | null;
    reader?: SecureElementReaderDescriptor | null;
    freshVerificationAt?: string | null;
    nowMs?: number;
  }): SecureElementPolicyDecision {
    const nowMs = params.nowMs ?? Date.now();
    const checkedAt = new Date(nowMs).toISOString();
    const matched = this.findMatchingPolicy(params.operationId);
    const mustRequireHw = Boolean(params.requireHardwareBackedExplicit || matched?.requireHardwareBackedAuth);

    if (!mustRequireHw) {
      return {
        allowed: true,
        failClosed: false,
        matchedPolicyId: matched?.policyId,
        verificationEnvironment: params.identity?.verificationEnvironment,
        reason: 'Operation does not mandate hardware-backed UICC authentication under current policy.',
        checkedAt,
      };
    }

    // Fail-closed checks for hardware-backed requirement
    if (!params.identity) {
      return {
        allowed: false,
        failClosed: true,
        matchedPolicyId: matched?.policyId,
        reason: `Fail-closed denial: operation "${params.operationId}" requires a registered SIM/UICC secure-element identity.`,
        checkedAt,
      };
    }

    if (params.identity.state === 'REVOKED' || params.identity.state === 'SUSPENDED') {
      return {
        allowed: false,
        failClosed: true,
        matchedPolicyId: matched?.policyId,
        verificationEnvironment: params.identity.verificationEnvironment,
        reason: `Fail-closed denial: secure element "${params.identity.secureElementId}" is ${params.identity.state}.`,
        checkedAt,
      };
    }

    if (params.identity.state === 'CARD_REMOVED' || params.identity.state === 'SIM_SWAP_BLOCKED') {
      return {
        allowed: false,
        failClosed: true,
        matchedPolicyId: matched?.policyId,
        verificationEnvironment: params.identity.verificationEnvironment,
        reason: `Fail-closed denial: secure element state is ${params.identity.state}.`,
        checkedAt,
      };
    }

    if (params.reader && !params.reader.cardPresent) {
      return {
        allowed: false,
        failClosed: true,
        matchedPolicyId: matched?.policyId,
        verificationEnvironment: params.identity.verificationEnvironment,
        reason: `Fail-closed denial: UICC card is not physically present in reader "${params.reader.readerId}".`,
        checkedAt,
      };
    }

    if (
      (matched?.requireDeviceBindingMatch ?? true) &&
      params.identity.boundDeviceNodeId !== params.deviceNodeId
    ) {
      return {
        allowed: false,
        failClosed: true,
        matchedPolicyId: matched?.policyId,
        verificationEnvironment: params.identity.verificationEnvironment,
        reason: `Fail-closed denial: SIM/UICC "${params.identity.secureElementId}" is bound to "${params.identity.boundDeviceNodeId}", not "${params.deviceNodeId}".`,
        checkedAt,
      };
    }

    if (
      params.identity.verificationEnvironment === 'simulated_test_harness' &&
      matched &&
      !matched.allowSimulatedInTests
    ) {
      return {
        allowed: false,
        failClosed: true,
        matchedPolicyId: matched.policyId,
        verificationEnvironment: 'simulated_test_harness',
        reason: `Fail-closed denial: policy "${matched.policyId}" requires physical UICC hardware, not simulated test harness.`,
        checkedAt,
      };
    }

    const maxAgeSec = matched?.maxChallengeAgeSeconds ?? 60;
    const verifiedAt = params.freshVerificationAt ?? params.identity.lastVerifiedAt;
    if (!verifiedAt) {
      return {
        allowed: false,
        failClosed: true,
        matchedPolicyId: matched?.policyId,
        verificationEnvironment: params.identity.verificationEnvironment,
        reason: `Fail-closed denial: no verified challenge-response recorded for "${params.identity.secureElementId}".`,
        checkedAt,
      };
    }
    const ageMs = nowMs - Date.parse(verifiedAt);
    if (Number.isNaN(ageMs) || ageMs > maxAgeSec * 1000) {
      return {
        allowed: false,
        failClosed: true,
        matchedPolicyId: matched?.policyId,
        verificationEnvironment: params.identity.verificationEnvironment,
        reason: `Fail-closed denial: last UICC challenge-response is stale (${Math.round(ageMs / 1000)}s > ${maxAgeSec}s limit).`,
        checkedAt,
      };
    }

    return {
      allowed: true,
      failClosed: false,
      matchedPolicyId: matched?.policyId,
      verificationEnvironment: params.identity.verificationEnvironment,
      reason: `Verified ${params.identity.verificationEnvironment} UICC identity "${params.identity.secureElementId}" authorized "${params.operationId}".`,
      checkedAt,
    };
  }
}
