import type { HardwareInterfaceClass } from '../udca/hardware-interfaces.js';
import { TransportProtocol } from '../messaging/types.js';

export const SDIM_SPEC_VERSION = '1.0.0';

/**
 * Honest hardware assurance tiers so peers and the Rank Assigner can distinguish
 * genuine hardware-backed roots of trust from OS-encrypted vaults or software keys.
 */
export type SdimAssuranceTier =
  | 'tier3_secure_element'
  | 'tier2_tee'
  | 'tier1_os_protected'
  | 'tier0_software';

export const SDIM_ASSURANCE_RANK: Record<SdimAssuranceTier, number> = {
  tier0_software: 0,
  tier1_os_protected: 1,
  tier2_tee: 2,
  tier3_secure_element: 3,
};

export const SDIM_ASSURANCE_WEIGHT: Record<SdimAssuranceTier, number> = {
  tier0_software: 0.4,
  tier1_os_protected: 0.65,
  tier2_tee: 0.85,
  tier3_secure_element: 1.0,
};

export type SdimLifecycleState =
  | 'UNPROVISIONED'
  | 'BOOTSTRAPPING'
  | 'ENROLLED_ACTIVE'
  | 'KEY_ROTATING'
  | 'SUSPENDED'
  | 'REVOKED'
  | 'DECOMMISSIONED';

/**
 * Cryptographic domain-separation tags inspired by Java Card / GlobalPlatform Security Domains.
 * A signature generated for one domain can NEVER be replayed in another domain.
 */
export type SdimSecurityDomain =
  | 'sdim.lifecycle.v1'
  | 'sdim.fed.v1'
  | 'sdim.arb.v1'
  | 'sdim.hw.v1';

export interface SdimLocator {
  transport: TransportProtocol;
  uri: string;
  priority: number;
  interfaceClass?: HardwareInterfaceClass;
  lastSeenAt: string;
  reachable?: boolean;
}

export interface SdimHardwareAttestation {
  providerId: string;
  assuranceTier: SdimAssuranceTier;
  hardwareBacked: boolean;
  hwRootAlgorithm?: 'ECDSA-P256' | 'Ed25519';
  hwRootPublicKeyPem?: string;
  attestationFormat:
    | 'android_key_attestation'
    | 'tpm2_quote'
    | 'secure_element_cert'
    | 'os_vault_envelope'
    | 'software_unattested';
  tpmDeviceDetected?: boolean;
  details: string;
}

/**
 * Backward-compatible SDIM metadata block embedded inside UDCA manifests & state snapshots.
 */
export interface SdimManifestExtension {
  sdimVersion: string;
  logicalNodeId: string;
  keyVersion: number;
  assuranceTier: SdimAssuranceTier;
  hardwareBacked: boolean;
  lifecycleState: SdimLifecycleState;
  revocationEpoch: number;
  locators: SdimLocator[];
  attestation: SdimHardwareAttestation;
  hwBindingSignatureBase64?: string;
}

export interface SdimDomainSignedEnvelope<T extends Record<string, unknown> = Record<string, unknown>> {
  domain: SdimSecurityDomain;
  nodeId: string;
  keyVersion: number;
  publicKeyPem: string;
  payload: T;
  payloadSha256: string;
  signatureBase64: string;
  hwBindingSignatureBase64?: string;
}

export interface SdimAuthChallenge {
  challengeId: string;
  verifierNodeId: string;
  expectedResponderNodeId?: string;
  nonce: string;
  issuedAt: string;
  expiresAt: string;
}

export interface SdimChallengeResponsePayload extends Record<string, unknown> {
  challengeId: string;
  verifierNodeId: string;
  responderNodeId: string;
  keyVersion: number;
  nonce: string;
  respondedAt: string;
  assuranceTier: SdimAssuranceTier;
  hardwareBacked: boolean;
  locators: SdimLocator[];
}

export type SignedSdimChallengeResponse = SdimDomainSignedEnvelope<SdimChallengeResponsePayload>;

export interface SdimKeyRotationPayload extends Record<string, unknown> {
  logicalNodeId: string;
  fromKeyVersion: number;
  toKeyVersion: number;
  previousPublicKeyPem: string;
  newPublicKeyPem: string;
  rotatedAt: string;
  reason: string;
  graceWindowSeconds: number;
}

export interface SdimKeyRotationRecord {
  domain: 'sdim.lifecycle.v1';
  payload: SdimKeyRotationPayload;
  payloadSha256: string;
  previousKeySignatureBase64: string;
  newKeySignatureBase64: string;
  hwRootSignatureBase64?: string;
}

export interface SdimRevocationPayload extends Record<string, unknown> {
  revocationId: string;
  targetNodeId: string;
  scope: 'all_keys' | 'single_key_version';
  revokedKeyVersion?: number;
  revocationEpoch: number;
  reason: string;
  revokedByNodeId: string;
  revokedAt: string;
}

export interface SdimRevocationRecord {
  domain: 'sdim.lifecycle.v1';
  payload: SdimRevocationPayload;
  payloadSha256: string;
  authorityPublicKeyPem: string;
  signatureBase64: string;
}

export interface SdimEnrollmentTicketPayload extends Record<string, unknown> {
  ticketId: string;
  issuerNodeId: string;
  label: string;
  requiredMinTier: SdimAssuranceTier;
  issuedAt: string;
  expiresAt: string;
  maxUses: number;
}

export interface SdimEnrollmentTicket {
  domain: 'sdim.lifecycle.v1';
  payload: SdimEnrollmentTicketPayload;
  payloadSha256: string;
  issuerPublicKeyPem: string;
  signatureBase64: string;
}

export type SdimProvisioningAction =
  | 'enroll_trust_anchor'
  | 'schedule_key_rotation'
  | 'update_locators'
  | 'suspend_node'
  | 'resume_node'
  | 'revoke_node'
  | 'decommission_node';

export interface SdimProvisioningPackagePayload extends Record<string, unknown> {
  packageId: string;
  targetNodeId: string;
  issuerNodeId: string;
  provisioningSeq: number;
  action: SdimProvisioningAction;
  requiresLocalConsent: boolean;
  issuedAt: string;
  expiresAt: string;
  parameters: Record<string, unknown>;
}

export interface SdimProvisioningPackage {
  domain: 'sdim.lifecycle.v1';
  payload: SdimProvisioningPackagePayload;
  payloadSha256: string;
  issuerPublicKeyPem: string;
  signatureBase64: string;
}

export interface SdimRoamingLocatorPayload extends Record<string, unknown> {
  nodeId: string;
  keyVersion: number;
  sequenceNumber: number;
  capturedAt: string;
  locators: SdimLocator[];
}

export type SignedSdimRoamingUpdate = SdimDomainSignedEnvelope<SdimRoamingLocatorPayload>;

export interface SdimStoredKeyMaterial {
  logicalNodeId: string;
  keyVersion: number;
  publicKeyPem: string;
  privateKeyPem: string;
  createdAt: string;
  rotatedAt?: string;
  previousPublicKeyPem?: string;
  previousKeyExpiresAt?: string;
  hwRootPublicKeyPem?: string;
  hwRootPrivateKeyPem?: string;
}

export interface SdimKeyProvider {
  readonly providerId: string;
  readonly assuranceTier: SdimAssuranceTier;
  readonly hardwareBacked: boolean;
  getAttestation(): SdimHardwareAttestation;
  loadKeyMaterial(): Promise<SdimStoredKeyMaterial | null>;
  saveKeyMaterial(material: SdimStoredKeyMaterial): Promise<void>;
}
