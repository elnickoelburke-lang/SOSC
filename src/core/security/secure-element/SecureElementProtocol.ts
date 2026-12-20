import crypto from 'node:crypto';
import { canonicalizeJson } from '../../udca/identity.js';

/**
 * SoSC Java Card UICC/SIM Secure Element APDU Protocol Specification (v1.0.0).
 *
 * Strictly adheres to ISO/IEC 7816-4 short/extended APDU framing and GlobalPlatform
 * logical channel rules. Private cryptographic keys are NEVER exportable: there is
 * deliberately no INS command to read or extract private key material.
 */

export const SOSC_SE_PROTOCOL_VERSION = '1.0.0';

/**
 * Proprietary SoSC Application Identifier (AID) for development UICC / Java Card applets.
 * Format: RID (A0 00 00 08 53 = experimental/private SoSC range) + PIX ('OSC' + 0x01).
 */
export const SOSC_APPLET_AID_HEX = 'A0000008534F534301';
export const SOSC_APPLET_AID_BYTES = Buffer.from(SOSC_APPLET_AID_HEX, 'hex');

export const APDU_CLA_ISO = 0x00;
export const APDU_CLA_SOSC = 0x80;

export const APDU_INS = {
  SELECT: 0xa4,
  GET_VERSION: 0x10,
  GET_STATUS: 0x12,
  GET_PUBLIC_KEY: 0x20,
  SIGN_CHALLENGE: 0x30,
  VERIFY_PROVISIONING_CRED: 0x40,
  ROTATE_KEY: 0x50,
  REVOKE_APPLET: 0x60,
} as const;

export const APDU_SW = {
  OK: 0x9000,
  WRONG_LENGTH: 0x6700,
  SECURITY_STATUS_NOT_SATISFIED: 0x6982,
  CONDITIONS_NOT_SATISFIED: 0x6985,
  WRONG_DATA: 0x6a80,
  FILE_OR_APPLET_NOT_FOUND: 0x6a82,
  INCORRECT_P1P2: 0x6a86,
  INS_NOT_SUPPORTED: 0x6d00,
  CLA_NOT_SUPPORTED: 0x6e00,
  APPLET_REVOKED: 0x6999,
  UNPROVISIONED: 0x6984,
} as const;

export interface ApduCommand {
  cla: number;
  ins: number;
  p1: number;
  p2: number;
  data?: Buffer;
  le?: number;
}

export interface ApduResponse {
  data: Buffer;
  sw1: number;
  sw2: number;
  sw: number;
  ok: boolean;
  statusText: string;
}

export interface SecureElementChallengeContext {
  protocolVersion: string;
  challengeId: string;
  nonce: string;
  deviceNodeId: string;
  secureElementId: string;
  operatorId?: string;
  operationId: string;
  sessionId: string;
  issuedAt: string;
  expiresAt: string;
}

export interface SecureElementChallengeSignature {
  challengeId: string;
  secureElementId: string;
  deviceNodeId: string;
  operationId: string;
  sessionId: string;
  protocolVersion: string;
  keyVersion: number;
  signatureCounter: number;
  algorithm: 'ECDSA-P256-SHA256';
  contextDigestSha256Hex: string;
  signatureDerBase64: string;
  signedAt: string;
}

export function describeStatusWord(sw: number): string {
  switch (sw) {
    case APDU_SW.OK:
      return 'OK (0x9000)';
    case APDU_SW.WRONG_LENGTH:
      return 'WRONG_LENGTH (0x6700)';
    case APDU_SW.SECURITY_STATUS_NOT_SATISFIED:
      return 'SECURITY_STATUS_NOT_SATISFIED (0x6982)';
    case APDU_SW.UNPROVISIONED:
      return 'APPLET_UNPROVISIONED (0x6984)';
    case APDU_SW.CONDITIONS_NOT_SATISFIED:
      return 'CONDITIONS_NOT_SATISFIED (0x6985)';
    case APDU_SW.APPLET_REVOKED:
      return 'APPLET_REVOKED (0x6999)';
    case APDU_SW.WRONG_DATA:
      return 'WRONG_DATA (0x6A80)';
    case APDU_SW.FILE_OR_APPLET_NOT_FOUND:
      return 'FILE_OR_APPLET_NOT_FOUND (0x6A82)';
    case APDU_SW.INCORRECT_P1P2:
      return 'INCORRECT_P1P2 (0x6A86)';
    case APDU_SW.INS_NOT_SUPPORTED:
      return 'INS_NOT_SUPPORTED (0x6D00)';
    case APDU_SW.CLA_NOT_SUPPORTED:
      return 'CLA_NOT_SUPPORTED (0x6E00)';
    default:
      return `SW_0x${sw.toString(16).toUpperCase().padStart(4, '0')}`;
  }
}

export function encodeApduCommand(cmd: ApduCommand): Buffer {
  const header = Buffer.from([cmd.cla & 0xff, cmd.ins & 0xff, cmd.p1 & 0xff, cmd.p2 & 0xff]);
  const data = cmd.data ?? Buffer.alloc(0);

  if (data.length > 255) {
    throw new Error(`Short APDU data length ${data.length} exceeds 255-byte UICC frame limit.`);
  }

  const parts: Buffer[] = [header];
  if (data.length > 0) {
    parts.push(Buffer.from([data.length]), data);
  }
  if (typeof cmd.le === 'number') {
    parts.push(Buffer.from([cmd.le & 0xff]));
  }
  return Buffer.concat(parts);
}

export function decodeApduCommand(raw: Buffer): ApduCommand {
  if (raw.length < 4) {
    throw new Error(`Malformed APDU command: expected >= 4 bytes, got ${raw.length}.`);
  }
  const cla = raw[0]!;
  const ins = raw[1]!;
  const p1 = raw[2]!;
  const p2 = raw[3]!;
  if (raw.length === 4) {
    return { cla, ins, p1, p2 };
  }
  if (raw.length === 5) {
    return { cla, ins, p1, p2, le: raw[4]! };
  }
  const lc = raw[4]!;
  if (raw.length === 5 + lc) {
    return { cla, ins, p1, p2, data: raw.subarray(5, 5 + lc) };
  }
  if (raw.length === 6 + lc) {
    return { cla, ins, p1, p2, data: raw.subarray(5, 5 + lc), le: raw[5 + lc]! };
  }
  throw new Error(`Malformed short APDU command length: len=${raw.length}, lc=${lc}.`);
}

export function encodeApduResponse(data: Buffer, sw: number): Buffer {
  const trailer = Buffer.from([(sw >> 8) & 0xff, sw & 0xff]);
  return Buffer.concat([data, trailer]);
}

export function decodeApduResponse(raw: Buffer): ApduResponse {
  if (raw.length < 2) {
    throw new Error(`Malformed APDU response: expected >= 2 bytes, got ${raw.length}.`);
  }
  const sw1 = raw[raw.length - 2]!;
  const sw2 = raw[raw.length - 1]!;
  const sw = (sw1 << 8) | sw2;
  return {
    data: raw.subarray(0, raw.length - 2),
    sw1,
    sw2,
    sw,
    ok: sw === APDU_SW.OK,
    statusText: describeStatusWord(sw),
  };
}

export function buildSelectAppletApdu(aidHex = SOSC_APPLET_AID_HEX): Buffer {
  return encodeApduCommand({
    cla: APDU_CLA_ISO,
    ins: APDU_INS.SELECT,
    p1: 0x04,
    p2: 0x00,
    data: Buffer.from(aidHex, 'hex'),
    le: 0x00,
  });
}

export function buildGetVersionApdu(): Buffer {
  return encodeApduCommand({
    cla: APDU_CLA_SOSC,
    ins: APDU_INS.GET_VERSION,
    p1: 0x00,
    p2: 0x00,
    le: 0x00,
  });
}

export function buildGetStatusApdu(): Buffer {
  return encodeApduCommand({
    cla: APDU_CLA_SOSC,
    ins: APDU_INS.GET_STATUS,
    p1: 0x00,
    p2: 0x00,
    le: 0x00,
  });
}

export function buildGetPublicKeyApdu(): Buffer {
  return encodeApduCommand({
    cla: APDU_CLA_SOSC,
    ins: APDU_INS.GET_PUBLIC_KEY,
    p1: 0x00,
    p2: 0x00,
    le: 0x00,
  });
}

/**
 * Computes the deterministic SHA-256 context-binding digest signed inside the UICC applet.
 * Binds protocolVersion, challengeId, fresh nonce, deviceNodeId, secureElementId,
 * operatorId, operationId, sessionId, and timestamps so signatures cannot be replayed
 * across devices, operations, or sessions.
 */
export function computeChallengeContextDigest(ctx: SecureElementChallengeContext): Buffer {
  const canonical = canonicalizeJson({
    domain: 'sosc.se.challenge.v1',
    protocolVersion: ctx.protocolVersion,
    challengeId: ctx.challengeId,
    nonce: ctx.nonce,
    deviceNodeId: ctx.deviceNodeId,
    secureElementId: ctx.secureElementId,
    operatorId: ctx.operatorId ?? null,
    operationId: ctx.operationId,
    sessionId: ctx.sessionId,
    issuedAt: ctx.issuedAt,
    expiresAt: ctx.expiresAt,
  });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest();
}

export function buildSignChallengeApdu(contextDigest32: Buffer): Buffer {
  if (contextDigest32.length !== 32) {
    throw new Error(`Challenge context digest must be exactly 32 bytes (SHA-256), got ${contextDigest32.length}.`);
  }
  return encodeApduCommand({
    cla: APDU_CLA_SOSC,
    ins: APDU_INS.SIGN_CHALLENGE,
    p1: 0x00,
    p2: 0x00,
    data: contextDigest32,
    le: 0x00,
  });
}

export function buildVerifyProvisioningApdu(credentialToken32: Buffer): Buffer {
  if (credentialToken32.length < 16 || credentialToken32.length > 64) {
    throw new Error('Provisioning credential token must be between 16 and 64 bytes.');
  }
  return encodeApduCommand({
    cla: APDU_CLA_SOSC,
    ins: APDU_INS.VERIFY_PROVISIONING_CRED,
    p1: 0x00,
    p2: 0x00,
    data: credentialToken32,
    le: 0x00,
  });
}

export function buildRotateKeyApdu(authorizationToken32: Buffer): Buffer {
  return encodeApduCommand({
    cla: APDU_CLA_SOSC,
    ins: APDU_INS.ROTATE_KEY,
    p1: 0x00,
    p2: 0x00,
    data: authorizationToken32,
    le: 0x00,
  });
}

export function buildRevokeAppletApdu(authorizationToken32: Buffer): Buffer {
  return encodeApduCommand({
    cla: APDU_CLA_SOSC,
    ins: APDU_INS.REVOKE_APPLET,
    p1: 0x00,
    p2: 0x00,
    data: authorizationToken32,
    le: 0x00,
  });
}

/**
 * Verifies an ECDSA P-256 signature returned by the Java Card applet against the
 * registered hardware public key PEM and recomputed context digest.
 */
export function verifySecureElementSignature(
  context: SecureElementChallengeContext,
  signature: SecureElementChallengeSignature,
  registeredPublicKeyPem: string
): { valid: boolean; reason?: string } {
  try {
    const recomputedDigest = computeChallengeContextDigest(context);
    const expectedHex = recomputedDigest.toString('hex');
    if (signature.contextDigestSha256Hex !== expectedHex) {
      return { valid: false, reason: 'Context-binding SHA-256 digest mismatch (device/operation/session altered).' };
    }
    if (
      signature.challengeId !== context.challengeId ||
      signature.deviceNodeId !== context.deviceNodeId ||
      signature.secureElementId !== context.secureElementId ||
      signature.operationId !== context.operationId ||
      signature.sessionId !== context.sessionId ||
      signature.protocolVersion !== context.protocolVersion
    ) {
      return { valid: false, reason: 'Signature metadata does not match bound challenge context.' };
    }

    const pubKey = crypto.createPublicKey(registeredPublicKeyPem);
    const sigBuf = Buffer.from(signature.signatureDerBase64, 'base64');
    // The applet signs the 32-byte contextDigest using ECDSA-with-SHA256 (ALG_ECDSA_SHA_256)
    const ok = crypto.verify('sha256', recomputedDigest, pubKey, sigBuf);
    if (!ok) {
      return { valid: false, reason: 'ECDSA P-256 signature verification failed against registered SE public key.' };
    }
    return { valid: true };
  } catch (err) {
    return { valid: false, reason: `Secure element signature verification error: ${(err as Error).message}` };
  }
}
