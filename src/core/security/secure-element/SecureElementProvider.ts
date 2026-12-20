import crypto from 'node:crypto';
import fs from 'node:fs';
import {
  APDU_CLA_ISO,
  APDU_CLA_SOSC,
  APDU_INS,
  APDU_SW,
  SOSC_APPLET_AID_HEX,
  SOSC_SE_PROTOCOL_VERSION,
  buildGetPublicKeyApdu,
  buildGetStatusApdu,
  buildGetVersionApdu,
  buildRevokeAppletApdu,
  buildRotateKeyApdu,
  buildSelectAppletApdu,
  buildSignChallengeApdu,
  buildVerifyProvisioningApdu,
  decodeApduCommand,
  decodeApduResponse,
  encodeApduResponse,
} from './SecureElementProtocol.js';

export type SecureElementType = 'uicc_sim' | 'euicc_esim' | 'embedded_se' | 'external_smartcard';

/**
 * Honest verification environment classification:
 * - `physical_hardware`: Verified over real Android OMAPI or physical PC/SC reader.
 * - `simulated_test_harness`: Software Java Card APDU state-machine strictly for automated testing.
 */
export type SecureElementVerificationEnvironment = 'physical_hardware' | 'simulated_test_harness';

export type ReaderAccessState =
  | 'accessible_applet_ready'
  | 'accessible_no_sosc_applet'
  | 'omapi_access_denied_ara_m'
  | 'card_absent'
  | 'omapi_unsupported'
  | 'unavailable';

export interface SecureElementReaderDescriptor {
  readerId: string;
  resourceUri: string; // e.g. secure-element://uicc/slot-1
  displayName: string;
  slotIndex: number;
  elementType: SecureElementType;
  verificationEnvironment: SecureElementVerificationEnvironment;
  cardPresent: boolean;
  omapiSupported: boolean;
  accessState: ReaderAccessState;
  appletSelected: boolean;
  appletAidHex?: string;
  appletVersion?: string;
  protocolVersion?: string;
  carrierOrIssuerNote?: string;
  discoveredAt: string;
}

export interface SecureElementAppletStatus {
  appletVersion: string;
  protocolVersion: string;
  provisioned: boolean;
  revoked: boolean;
  keyVersion: number;
  signatureCounter: number;
  algorithm: 'ECDSA-P256-SHA256';
  privateKeyExportable: false;
}

export interface SecureElementSessionHandle {
  sessionId: string;
  readerId: string;
  resourceUri: string;
  channelNumber: number;
  openedAt: string;
  active: boolean;
}

/**
 * Common hardware-agnostic abstraction supporting physical UICC/SIM, eUICC,
 * embedded secure elements (eSE), Android OMAPI bridge, and explicitly-labeled
 * simulated test harnesses.
 */
export interface SecureElementProvider {
  readonly providerId: string;
  readonly verificationEnvironment: SecureElementVerificationEnvironment;
  discoverReaders(): Promise<SecureElementReaderDescriptor[]>;
  openSession(readerId: string, aidHex?: string): Promise<SecureElementSessionHandle>;
  transmitApdu(sessionId: string, commandApdu: Buffer): Promise<Buffer>;
  closeSession(sessionId: string): Promise<void>;
  getAppletStatus(sessionId: string): Promise<SecureElementAppletStatus>;
  getPublicKeyPem(sessionId: string): Promise<string>;
  signChallengeDigest(
    sessionId: string,
    contextDigest32: Buffer
  ): Promise<{ signatureDerBase64: string; keyVersion: number; signatureCounter: number }>;
}

/**
 * Honest read-only host smartcard/UICC probe for Linux/macOS/Windows Node runtimes.
 * Never fabricates a physical SIM when running on a container or server without UICC hardware.
 */
export class HostReadOnlySecureElementProvider implements SecureElementProvider {
  readonly providerId = 'se.provider.host_readonly';
  readonly verificationEnvironment: SecureElementVerificationEnvironment = 'physical_hardware';

  async discoverReaders(): Promise<SecureElementReaderDescriptor[]> {
    const nowIso = new Date().toISOString();
    const pcscSocketPresent =
      fs.existsSync('/run/pcscd/pcscd.comm') || fs.existsSync('/var/run/pcscd/pcscd.comm');
    const usbSmartcardNodes = fs.existsSync('/dev/bus/usb')
      ? fs.readdirSync('/dev/bus/usb').length
      : 0;

    return [
      {
        readerId: 'host-uicc-probe-0',
        resourceUri: 'secure-element://uicc/slot-1',
        displayName: 'Host UICC/Smartcard Interface (Read-Only Probe)',
        slotIndex: 1,
        elementType: 'uicc_sim',
        verificationEnvironment: 'physical_hardware',
        cardPresent: false,
        omapiSupported: false,
        accessState: pcscSocketPresent ? 'card_absent' : 'omapi_unsupported',
        appletSelected: false,
        carrierOrIssuerNote: pcscSocketPresent
          ? 'PC/SC daemon detected on host, but no provisioned SoSC UICC card is attached.'
          : `Node host has no Android OMAPI or PC/SC daemon (${usbSmartcardNodes} USB bus node(s)). Connect an enrolled Android OMAPI agent or programmable development UICC.`,
        discoveredAt: nowIso,
      },
    ];
  }

  async openSession(_readerId: string): Promise<SecureElementSessionHandle> {
    throw new Error(
      'No physical UICC/OMAPI secure element session is available directly on this Node host. Use an enrolled Android OMAPI agent.'
    );
  }

  async transmitApdu(_sessionId: string, _commandApdu: Buffer): Promise<Buffer> {
    throw new Error('No physical secure element session is open on this Node host.');
  }

  async closeSession(_sessionId: string): Promise<void> {
    // No-op when no local session exists
  }

  async getAppletStatus(_sessionId: string): Promise<SecureElementAppletStatus> {
    throw new Error('No physical UICC applet selected on this Node host.');
  }

  async getPublicKeyPem(_sessionId: string): Promise<string> {
    throw new Error('No physical UICC applet selected on this Node host.');
  }

  async signChallengeDigest(): Promise<{ signatureDerBase64: string; keyVersion: number; signatureCounter: number }> {
    throw new Error('No physical UICC applet available to sign challenges on this Node host.');
  }
}

/**
 * Software Java Card UICC APDU Test Harness strictly for automated verification of:
 * - Reader & applet discovery
 * - ISO 7816-4 APDU framing & error status words
 * - Non-exportable ECDSA P-256 key generation & challenge-response signing
 * - Provisioning verification, key rotation, revocation, SIM removal/replacement, and session recovery
 *
 * ALWAYS reports `verificationEnvironment = 'simulated_test_harness'` so it can NEVER be
 * confused with physical SIM/UICC hardware verification.
 */
export class SimulatedJavaCardUiccProvider implements SecureElementProvider {
  readonly providerId: string;
  readonly verificationEnvironment: SecureElementVerificationEnvironment = 'simulated_test_harness';

  private readonly readerId: string;
  private readonly resourceUri: string;
  private readonly slotIndex: number;
  private readonly elementType: SecureElementType;
  private readonly appletVersion = '1.0.0';
  private readonly provisioningSecret: Buffer;

  private cardPresent: boolean;
  private araMAccessAllowed: boolean;
  private appletInstalled: boolean;
  private provisioned: boolean;
  private revoked = false;
  private keyVersion = 1;
  private signatureCounter = 0;
  private cardSerialHex: string;

  // Non-exportable inside the simulated applet: NEVER exposed via any getter or APDU
  private privateKey: crypto.KeyObject;
  private publicKeyPem: string;

  private sessions = new Map<string, SecureElementSessionHandle & { selected: boolean }>();
  private nextChannel = 1;
  private failNextTransmits = 0;

  constructor(options: {
    providerId?: string;
    readerId?: string;
    slotIndex?: number;
    elementType?: SecureElementType;
    cardPresent?: boolean;
    araMAccessAllowed?: boolean;
    appletInstalled?: boolean;
    provisioned?: boolean;
    provisioningSecretHex?: string;
  } = {}) {
    this.providerId = options.providerId ?? 'se.provider.simulated_javacard_uicc';
    this.slotIndex = options.slotIndex ?? 1;
    this.elementType = options.elementType ?? 'uicc_sim';
    this.readerId = options.readerId ?? `SIM${this.slotIndex}`;
    this.resourceUri = `secure-element://uicc/slot-${this.slotIndex}`;
    this.cardPresent = options.cardPresent ?? true;
    this.araMAccessAllowed = options.araMAccessAllowed ?? true;
    this.appletInstalled = options.appletInstalled ?? true;
    this.provisioned = options.provisioned ?? true;
    this.provisioningSecret = options.provisioningSecretHex
      ? Buffer.from(options.provisioningSecretHex, 'hex')
      : crypto.randomBytes(32);
    this.cardSerialHex = crypto.randomBytes(8).toString('hex');

    const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    this.privateKey = pair.privateKey;
    this.publicKeyPem = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  }

  getProvisioningSecretForTest(): Buffer {
    return Buffer.from(this.provisioningSecret);
  }

  getCardSerialHex(): string {
    return this.cardSerialHex;
  }

  /** Simulates physical SIM removal: drops all open logical channels immediately. */
  simulateCardRemoval(): void {
    this.cardPresent = false;
    for (const s of this.sessions.values()) {
      s.active = false;
    }
    this.sessions.clear();
  }

  /** Simulates inserting a different programmable UICC card with a brand-new hardware keypair. */
  simulateCardReplacement(options: { appletInstalled?: boolean; provisioned?: boolean } = {}): void {
    this.simulateCardRemoval();
    this.cardPresent = true;
    this.appletInstalled = options.appletInstalled ?? true;
    this.provisioned = options.provisioned ?? true;
    this.revoked = false;
    this.keyVersion = 1;
    this.signatureCounter = 0;
    this.cardSerialHex = crypto.randomBytes(8).toString('hex');
    const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    this.privateKey = pair.privateKey;
    this.publicKeyPem = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  }

  /** Simulates reinserting the SAME physical card. */
  simulateCardReinsert(): void {
    this.cardPresent = true;
  }

  /** Simulates carrier/GlobalPlatform ARA-M access restriction blocking third-party app selection. */
  setAraMAccessAllowed(allowed: boolean): void {
    this.araMAccessAllowed = allowed;
    if (!allowed) {
      for (const s of this.sessions.values()) {
        s.active = false;
      }
      this.sessions.clear();
    }
  }

  /** Simulates transient OMAPI / APDU transport failures for session recovery testing. */
  injectTransientSessionFailures(count: number): void {
    this.failNextTransmits = Math.max(0, Math.round(count));
  }

  async discoverReaders(): Promise<SecureElementReaderDescriptor[]> {
    let accessState: ReaderAccessState = 'accessible_applet_ready';
    if (!this.cardPresent) {
      accessState = 'card_absent';
    } else if (!this.araMAccessAllowed) {
      accessState = 'omapi_access_denied_ara_m';
    } else if (!this.appletInstalled) {
      accessState = 'accessible_no_sosc_applet';
    }

    return [
      {
        readerId: this.readerId,
        resourceUri: this.resourceUri,
        displayName: `Simulated Development UICC (${this.readerId} / ${this.cardSerialHex.slice(0, 8)})`,
        slotIndex: this.slotIndex,
        elementType: this.elementType,
        verificationEnvironment: 'simulated_test_harness',
        cardPresent: this.cardPresent,
        omapiSupported: true,
        accessState,
        appletSelected: accessState === 'accessible_applet_ready',
        appletAidHex: this.appletInstalled ? SOSC_APPLET_AID_HEX : undefined,
        appletVersion: this.appletInstalled ? this.appletVersion : undefined,
        protocolVersion: this.appletInstalled ? SOSC_SE_PROTOCOL_VERSION : undefined,
        carrierOrIssuerNote:
          'SIMULATED TEST HARNESS (non-hardware): exercises exact ISO 7816-4 APDU protocol and ECDSA P-256 cryptography.',
        discoveredAt: new Date().toISOString(),
      },
    ];
  }

  async openSession(readerId: string, aidHex = SOSC_APPLET_AID_HEX): Promise<SecureElementSessionHandle> {
    if (readerId !== this.readerId) {
      throw new Error(`Secure element reader "${readerId}" not found.`);
    }
    if (!this.cardPresent) {
      throw new Error(`UICC card is absent in reader "${readerId}".`);
    }
    if (!this.araMAccessAllowed) {
      throw new Error(
        `OMAPI SecurityException: GlobalPlatform ARA-M access rules deny application access to "${readerId}".`
      );
    }
    const sessionId = `se_sess_${crypto.randomBytes(6).toString('hex')}`;
    const handle: SecureElementSessionHandle & { selected: boolean } = {
      sessionId,
      readerId,
      resourceUri: this.resourceUri,
      channelNumber: this.nextChannel++,
      openedAt: new Date().toISOString(),
      active: true,
      selected: false,
    };
    this.sessions.set(sessionId, handle);

    // Select SoSC Java Card applet over the logical channel
    const selectRes = decodeApduResponse(await this.transmitApdu(sessionId, buildSelectAppletApdu(aidHex)));
    if (!selectRes.ok) {
      this.sessions.delete(sessionId);
      throw new Error(`Applet SELECT failed for AID ${aidHex}: ${selectRes.statusText}`);
    }
    handle.selected = true;
    return {
      sessionId: handle.sessionId,
      readerId: handle.readerId,
      resourceUri: handle.resourceUri,
      channelNumber: handle.channelNumber,
      openedAt: handle.openedAt,
      active: handle.active,
    };
  }

  async closeSession(sessionId: string): Promise<void> {
    const sess = this.sessions.get(sessionId);
    if (sess) {
      sess.active = false;
      this.sessions.delete(sessionId);
    }
  }

  async transmitApdu(sessionId: string, commandApdu: Buffer): Promise<Buffer> {
    const sess = this.sessions.get(sessionId);
    if (!sess || !sess.active) {
      throw new Error(`Secure element session "${sessionId}" is closed or invalid.`);
    }
    if (!this.cardPresent) {
      sess.active = false;
      this.sessions.delete(sessionId);
      throw new Error('UICC card removed during APDU transmission (IOException).');
    }
    if (this.failNextTransmits > 0) {
      this.failNextTransmits -= 1;
      sess.active = false;
      this.sessions.delete(sessionId);
      throw new Error('Transient OMAPI logical channel transport failure (session dropped).');
    }

    const cmd = decodeApduCommand(commandApdu);

    // ISO 7816-4 SELECT by AID
    if (cmd.cla === APDU_CLA_ISO && cmd.ins === APDU_INS.SELECT) {
      if (!this.appletInstalled || !cmd.data || cmd.data.toString('hex').toUpperCase() !== SOSC_APPLET_AID_HEX) {
        return encodeApduResponse(Buffer.alloc(0), APDU_SW.FILE_OR_APPLET_NOT_FOUND);
      }
      sess.selected = true;
      const meta = Buffer.from(
        JSON.stringify({
          aid: SOSC_APPLET_AID_HEX,
          appletVersion: this.appletVersion,
          protocolVersion: SOSC_SE_PROTOCOL_VERSION,
        }),
        'utf8'
      );
      return encodeApduResponse(meta, APDU_SW.OK);
    }

    if (!sess.selected) {
      return encodeApduResponse(Buffer.alloc(0), APDU_SW.CONDITIONS_NOT_SATISFIED);
    }
    if (cmd.cla !== APDU_CLA_SOSC) {
      return encodeApduResponse(Buffer.alloc(0), APDU_SW.CLA_NOT_SUPPORTED);
    }

    switch (cmd.ins) {
      case APDU_INS.GET_VERSION: {
        const ver = Buffer.from(`${this.appletVersion}|${SOSC_SE_PROTOCOL_VERSION}`, 'utf8');
        return encodeApduResponse(ver, APDU_SW.OK);
      }

      case APDU_INS.GET_STATUS: {
        const statusBuf = Buffer.alloc(10);
        statusBuf[0] = this.provisioned ? 0x01 : 0x00;
        statusBuf[1] = this.revoked ? 0x01 : 0x00;
        statusBuf.writeUInt32BE(this.keyVersion, 2);
        statusBuf.writeUInt32BE(this.signatureCounter, 6);
        return encodeApduResponse(statusBuf, APDU_SW.OK);
      }

      case APDU_INS.GET_PUBLIC_KEY: {
        if (this.revoked) {
          return encodeApduResponse(Buffer.alloc(0), APDU_SW.APPLET_REVOKED);
        }
        if (!this.provisioned) {
          return encodeApduResponse(Buffer.alloc(0), APDU_SW.UNPROVISIONED);
        }
        const spkiDer = crypto.createPublicKey(this.publicKeyPem).export({ type: 'spki', format: 'der' });
        return encodeApduResponse(Buffer.from(spkiDer), APDU_SW.OK);
      }

      case APDU_INS.SIGN_CHALLENGE: {
        if (this.revoked) {
          return encodeApduResponse(Buffer.alloc(0), APDU_SW.APPLET_REVOKED);
        }
        if (!this.provisioned) {
          return encodeApduResponse(Buffer.alloc(0), APDU_SW.UNPROVISIONED);
        }
        if (!cmd.data || cmd.data.length !== 32) {
          return encodeApduResponse(Buffer.alloc(0), APDU_SW.WRONG_LENGTH);
        }
        this.signatureCounter += 1;
        const sigDer = crypto.sign('sha256', cmd.data, this.privateKey);
        const header = Buffer.alloc(8);
        header.writeUInt32BE(this.keyVersion, 0);
        header.writeUInt32BE(this.signatureCounter, 4);
        return encodeApduResponse(Buffer.concat([header, sigDer]), APDU_SW.OK);
      }

      case APDU_INS.VERIFY_PROVISIONING_CRED: {
        if (this.revoked) {
          return encodeApduResponse(Buffer.alloc(0), APDU_SW.APPLET_REVOKED);
        }
        if (
          !cmd.data ||
          cmd.data.length !== this.provisioningSecret.length ||
          !crypto.timingSafeEqual(cmd.data, this.provisioningSecret)
        ) {
          return encodeApduResponse(Buffer.alloc(0), APDU_SW.SECURITY_STATUS_NOT_SATISFIED);
        }
        this.provisioned = true;
        return encodeApduResponse(Buffer.from([0x01]), APDU_SW.OK);
      }

      case APDU_INS.ROTATE_KEY: {
        if (this.revoked) {
          return encodeApduResponse(Buffer.alloc(0), APDU_SW.APPLET_REVOKED);
        }
        if (
          !cmd.data ||
          cmd.data.length !== this.provisioningSecret.length ||
          !crypto.timingSafeEqual(cmd.data, this.provisioningSecret)
        ) {
          return encodeApduResponse(Buffer.alloc(0), APDU_SW.SECURITY_STATUS_NOT_SATISFIED);
        }
        const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
        this.privateKey = pair.privateKey;
        this.publicKeyPem = pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
        this.keyVersion += 1;
        const spkiDer = pair.publicKey.export({ type: 'spki', format: 'der' });
        const verBuf = Buffer.alloc(4);
        verBuf.writeUInt32BE(this.keyVersion, 0);
        return encodeApduResponse(Buffer.concat([verBuf, Buffer.from(spkiDer)]), APDU_SW.OK);
      }

      case APDU_INS.REVOKE_APPLET: {
        if (
          !cmd.data ||
          cmd.data.length !== this.provisioningSecret.length ||
          !crypto.timingSafeEqual(cmd.data, this.provisioningSecret)
        ) {
          return encodeApduResponse(Buffer.alloc(0), APDU_SW.SECURITY_STATUS_NOT_SATISFIED);
        }
        this.revoked = true;
        return encodeApduResponse(Buffer.from([0x01]), APDU_SW.OK);
      }

      default:
        return encodeApduResponse(Buffer.alloc(0), APDU_SW.INS_NOT_SUPPORTED);
    }
  }

  async getAppletStatus(sessionId: string): Promise<SecureElementAppletStatus> {
    const verResp = decodeApduResponse(await this.transmitApdu(sessionId, buildGetVersionApdu()));
    if (!verResp.ok) throw new Error(`GET_VERSION failed: ${verResp.statusText}`);
    const [appletVersion, protocolVersion] = verResp.data.toString('utf8').split('|');

    const stResp = decodeApduResponse(await this.transmitApdu(sessionId, buildGetStatusApdu()));
    if (!stResp.ok || stResp.data.length < 10) {
      throw new Error(`GET_STATUS failed: ${stResp.statusText}`);
    }
    return {
      appletVersion: appletVersion || this.appletVersion,
      protocolVersion: protocolVersion || SOSC_SE_PROTOCOL_VERSION,
      provisioned: stResp.data[0] === 0x01,
      revoked: stResp.data[1] === 0x01,
      keyVersion: stResp.data.readUInt32BE(2),
      signatureCounter: stResp.data.readUInt32BE(6),
      algorithm: 'ECDSA-P256-SHA256',
      privateKeyExportable: false,
    };
  }

  async getPublicKeyPem(sessionId: string): Promise<string> {
    const resp = decodeApduResponse(await this.transmitApdu(sessionId, buildGetPublicKeyApdu()));
    if (!resp.ok) {
      throw new Error(`GET_PUBLIC_KEY failed: ${resp.statusText}`);
    }
    const pubKey = crypto.createPublicKey({ key: resp.data, format: 'der', type: 'spki' });
    return pubKey.export({ type: 'spki', format: 'pem' }).toString();
  }

  async signChallengeDigest(
    sessionId: string,
    contextDigest32: Buffer
  ): Promise<{ signatureDerBase64: string; keyVersion: number; signatureCounter: number }> {
    const resp = decodeApduResponse(await this.transmitApdu(sessionId, buildSignChallengeApdu(contextDigest32)));
    if (!resp.ok || resp.data.length < 10) {
      throw new Error(`SIGN_CHALLENGE failed: ${resp.statusText}`);
    }
    const keyVersion = resp.data.readUInt32BE(0);
    const signatureCounter = resp.data.readUInt32BE(4);
    const sigDer = resp.data.subarray(8);
    return {
      signatureDerBase64: sigDer.toString('base64'),
      keyVersion,
      signatureCounter,
    };
  }

  async verifyProvisioningCredential(sessionId: string, token: Buffer): Promise<boolean> {
    const resp = decodeApduResponse(await this.transmitApdu(sessionId, buildVerifyProvisioningApdu(token)));
    return resp.ok;
  }

  async rotateOnCardKey(sessionId: string, authToken: Buffer): Promise<{ keyVersion: number; publicKeyPem: string }> {
    const resp = decodeApduResponse(await this.transmitApdu(sessionId, buildRotateKeyApdu(authToken)));
    if (!resp.ok || resp.data.length < 10) {
      throw new Error(`ROTATE_KEY failed: ${resp.statusText}`);
    }
    const keyVersion = resp.data.readUInt32BE(0);
    const pubDer = resp.data.subarray(4);
    const pubKey = crypto.createPublicKey({ key: pubDer, format: 'der', type: 'spki' });
    return {
      keyVersion,
      publicKeyPem: pubKey.export({ type: 'spki', format: 'pem' }).toString(),
    };
  }

  async revokeOnCardApplet(sessionId: string, authToken: Buffer): Promise<boolean> {
    const resp = decodeApduResponse(await this.transmitApdu(sessionId, buildRevokeAppletApdu(authToken)));
    return resp.ok;
  }
}
