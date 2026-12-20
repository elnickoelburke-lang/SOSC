package org.sosc.javacard.identity;

/**
 * SoSC Java Card Identity Applet Protocol Specification (v1.0.0).
 *
 * ISO/IEC 7816-4 CLA/INS/SW constants matching:
 * - TypeScript: src/core/security/secure-element/SecureElementProtocol.ts
 * - Android OMAPI: android-agent/.../secureelement/ApduCommandDispatcher.kt
 *
 * Security invariant: There is NO INS command to export private keys from the UICC.
 */
public final class AppletProtocol {
    public static final byte CLA_SOSC = (byte) 0x80;

    public static final byte INS_GET_VERSION = (byte) 0x10;
    public static final byte INS_GET_STATUS = (byte) 0x12;
    public static final byte INS_GET_PUBLIC_KEY = (byte) 0x20;
    public static final byte INS_SIGN_CHALLENGE = (byte) 0x30;
    public static final byte INS_VERIFY_PROVISIONING_CRED = (byte) 0x40;
    public static final byte INS_ROTATE_KEY = (byte) 0x50;
    public static final byte INS_REVOKE_APPLET = (byte) 0x60;

    // SoSC custom status words (ISO 7816-4 compliant)
    public static final short SW_APPLET_UNPROVISIONED = (short) 0x6984;
    public static final short SW_APPLET_REVOKED = (short) 0x6999;

    // AID: A0 00 00 08 53 4F 53 43 01
    public static final byte[] SOSC_AID = {
        (byte) 0xA0, (byte) 0x00, (byte) 0x00, (byte) 0x08,
        (byte) 0x53, (byte) 0x4F, (byte) 0x53, (byte) 0x43, (byte) 0x01
    };

    // ASCII "1.0.0|1.0.0" (appletVersion|protocolVersion)
    public static final byte[] VERSION_BYTES = {
        '1', '.', '0', '.', '0', '|', '1', '.', '0', '.', '0'
    };

    public static final short CHALLENGE_DIGEST_LEN = 32;
    public static final short PROVISIONING_TOKEN_LEN = 32;

    private AppletProtocol() {}
}
