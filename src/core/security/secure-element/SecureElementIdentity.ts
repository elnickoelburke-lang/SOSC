import crypto from 'node:crypto';
import { SecureElementType, SecureElementVerificationEnvironment } from './SecureElementProvider.js';

/**
 * STRICT IDENTITY SEPARATION MODEL:
 * - `deviceNodeId`: Logical SoSC device identity managed by SDIM/UDCA (e.g. udca:node:...)
 * - `secureElementId`: Hardware secure-element identity derived from UICC/eUICC public key (e.g. se:uicc:...)
 * - `operatorId`: Participating human/operator identity (e.g. operator.admin)
 *
 * A SIM/UICC can physically move between devices. Separating these identities prevents
 * a SIM swap from silently transferring device trust or operator permissions.
 */

export type SecureElementIdentityState =
  | 'UNBOUND'
  | 'BOUND_ACTIVE'
  | 'KEY_ROTATED'
  | 'SUSPENDED'
  | 'REVOKED'
  | 'CARD_REMOVED'
  | 'SIM_SWAP_BLOCKED';

export interface SecureElementIdentityRecord {
  secureElementId: string;
  readerId: string;
  resourceUri: string;
  elementType: SecureElementType;
  verificationEnvironment: SecureElementVerificationEnvironment;
  boundDeviceNodeId: string;
  boundOperatorId?: string;
  publicKeyPem: string;
  publicKeyFingerprintSha256: string;
  keyVersion: number;
  lastSignatureCounter: number;
  appletVersion: string;
  protocolVersion: string;
  state: SecureElementIdentityState;
  enrolledAt: string;
  updatedAt: string;
  lastVerifiedAt?: string;
  revokedAt?: string;
  revokedReason?: string;
  previousPublicKeys: Array<{ keyVersion: number; publicKeyPem: string; rotatedAt: string }>;
}

export function deriveSecureElementId(publicKeyPem: string, elementType: SecureElementType): string {
  const pubKey = crypto.createPublicKey(publicKeyPem);
  const spkiDer = pubKey.export({ type: 'spki', format: 'der' });
  const fp = crypto.createHash('sha256').update(spkiDer).digest('hex').slice(0, 24);
  const prefix = elementType === 'euicc_esim' ? 'euicc' : elementType === 'embedded_se' ? 'ese' : 'uicc';
  return `se:${prefix}:${fp}`;
}

export function computePublicKeyFingerprint(publicKeyPem: string): string {
  const pubKey = crypto.createPublicKey(publicKeyPem);
  const spkiDer = pubKey.export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(spkiDer).digest('hex');
}

/**
 * Evaluates whether a presented secure-element public key on a given device matches
 * its previously bound device identity, explicitly detecting physical SIM swaps.
 */
export function evaluateSimSwapBoundary(
  record: SecureElementIdentityRecord,
  presentingDeviceNodeId: string,
  presentedPublicKeyPem: string
): {
  consistent: boolean;
  simSwapDetected: boolean;
  deviceMismatchDetected: boolean;
  reason: string;
} {
  if (record.boundDeviceNodeId !== presentingDeviceNodeId) {
    return {
      consistent: false,
      simSwapDetected: true,
      deviceMismatchDetected: true,
      reason: `SIM/UICC "${record.secureElementId}" is bound to device "${record.boundDeviceNodeId}" but was presented by "${presentingDeviceNodeId}". Trust transfer denied; explicit re-enrollment required.`,
    };
  }
  const presentedFp = computePublicKeyFingerprint(presentedPublicKeyPem);
  if (presentedFp !== record.publicKeyFingerprintSha256) {
    return {
      consistent: false,
      simSwapDetected: true,
      deviceMismatchDetected: false,
      reason: `Reader "${record.readerId}" presented an unrecognized UICC key fingerprint (${presentedFp.slice(0, 12)}) differing from registered "${record.publicKeyFingerprintSha256.slice(0, 12)}". Card replacement or SIM swap detected.`,
    };
  }
  return {
    consistent: true,
    simSwapDetected: false,
    deviceMismatchDetected: false,
    reason: 'Secure element identity and device binding verified.',
  };
}
