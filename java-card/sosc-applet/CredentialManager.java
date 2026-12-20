package org.sosc.javacard.identity;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.ECPrivateKey;
import javacard.security.ECPublicKey;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;

/**
 * On-card non-exportable ECDSA P-256 credential manager for SoSC UICC/SIM.
 *
 * Security invariants:
 * 1. Private key is generated inside the secure element and NEVER exported.
 * 2. Provisioning/rotation/revocation require constant-time verification of the
 *    issuer-provisioned 32-byte authorization credential.
 * 3. Revocation is irreversible on-card and clears private key material immediately.
 */
public final class CredentialManager {
    // NIST P-256 (secp256r1) domain parameters for Java Card EC_FP 256-bit keys
    private static final byte[] SECP256R1_P = {
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF
    };
    private static final byte[] SECP256R1_A = {
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFC
    };
    private static final byte[] SECP256R1_B = {
        0x5A, (byte) 0xC6, 0x35, (byte) 0xD8, (byte) 0xAA, 0x3A, (byte) 0x93, (byte) 0xE7,
        (byte) 0xB3, (byte) 0xEB, (byte) 0xBD, 0x55, 0x76, (byte) 0x98, (byte) 0x86, (byte) 0xBC,
        0x65, 0x1D, 0x06, (byte) 0xB0, (byte) 0xCC, 0x53, (byte) 0xB0, (byte) 0xF6,
        0x3B, (byte) 0xCE, 0x3C, 0x3E, 0x27, (byte) 0xD2, 0x60, 0x4B
    };
    private static final byte[] SECP256R1_G = {
        0x04,
        0x6B, 0x17, (byte) 0xD1, (byte) 0xF2, (byte) 0xE1, 0x2C, 0x42, 0x47,
        (byte) 0xF8, (byte) 0xBC, (byte) 0xE6, (byte) 0xE5, 0x63, (byte) 0xA4, 0x40, (byte) 0xF2,
        0x77, 0x03, 0x7D, (byte) 0x81, 0x2D, (byte) 0xEB, 0x33, (byte) 0xA0,
        (byte) 0xF4, (byte) 0xA1, 0x39, 0x45, (byte) 0xD8, (byte) 0x98, (byte) 0xC2, (byte) 0x96,
        0x4F, (byte) 0xE3, 0x42, (byte) 0xE2, (byte) 0xFE, 0x1A, 0x7F, (byte) 0x9B,
        (byte) 0x8E, (byte) 0xE7, (byte) 0xEB, 0x4A, 0x7C, 0x0F, (byte) 0x9E, 0x16,
        0x2B, (byte) 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, (byte) 0xCE,
        (byte) 0xCB, (byte) 0xB6, 0x40, 0x68, 0x37, (byte) 0xBF, 0x51, (byte) 0xF5
    };
    private static final byte[] SECP256R1_R = {
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 0x00, 0x00, 0x00, 0x00,
        (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF,
        (byte) 0xBC, (byte) 0xE6, (byte) 0xFA, (byte) 0xAD, (byte) 0xA7, 0x17, (byte) 0x9E, (byte) 0x84,
        (byte) 0xF3, (byte) 0xB9, (byte) 0xCA, (byte) 0xC2, (byte) 0xFC, 0x63, 0x25, 0x51
    };

    private final KeyPair keyPair;
    private final byte[] provisioningSecret;
    private boolean provisioned;
    private boolean revoked;
    private int keyVersion;

    public CredentialManager(byte[] initialSecret, short offset, short length) {
        if (length != AppletProtocol.PROVISIONING_TOKEN_LEN) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        this.provisioningSecret = new byte[AppletProtocol.PROVISIONING_TOKEN_LEN];
        Util.arrayCopyNonAtomic(initialSecret, offset, this.provisioningSecret, (short) 0, length);

        ECPrivateKey priv = (ECPrivateKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PRIVATE, KeyBuilder.LENGTH_EC_FP_256, false);
        ECPublicKey pub = (ECPublicKey) KeyBuilder.buildKey(KeyBuilder.TYPE_EC_FP_PUBLIC, KeyBuilder.LENGTH_EC_FP_256, false);
        configureSecp256r1(priv);
        configureSecp256r1(pub);

        this.keyPair = new KeyPair(pub, priv);
        this.keyPair.genKeyPair();
        this.keyVersion = 1;
        this.provisioned = false;
        this.revoked = false;
    }

    private static void configureSecp256r1(javacard.security.ECKey key) {
        key.setFieldFP(SECP256R1_P, (short) 0, (short) SECP256R1_P.length);
        key.setA(SECP256R1_A, (short) 0, (short) SECP256R1_A.length);
        key.setB(SECP256R1_B, (short) 0, (short) SECP256R1_B.length);
        key.setG(SECP256R1_G, (short) 0, (short) SECP256R1_G.length);
        key.setR(SECP256R1_R, (short) 0, (short) SECP256R1_R.length);
        key.setK((short) 1);
    }

    public boolean isProvisioned() {
        return provisioned;
    }

    public boolean isRevoked() {
        return revoked;
    }

    public int getKeyVersion() {
        return keyVersion;
    }

    public void assertOperational() {
        if (revoked) {
            ISOException.throwIt(AppletProtocol.SW_APPLET_REVOKED);
        }
        if (!provisioned) {
            ISOException.throwIt(AppletProtocol.SW_APPLET_UNPROVISIONED);
        }
    }

    public boolean verifyAuthorizationToken(byte[] buf, short offset, short length) {
        if (length != AppletProtocol.PROVISIONING_TOKEN_LEN) {
            return false;
        }
        // Constant-time byte comparison to resist timing side-channels on card
        byte diff = 0;
        for (short i = 0; i < AppletProtocol.PROVISIONING_TOKEN_LEN; i++) {
            diff |= (byte) (buf[(short) (offset + i)] ^ provisioningSecret[i]);
        }
        return diff == 0;
    }

    public void verifyAndProvision(byte[] buf, short offset, short length) {
        if (revoked) {
            ISOException.throwIt(AppletProtocol.SW_APPLET_REVOKED);
        }
        if (!verifyAuthorizationToken(buf, offset, length)) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        JCSystem.beginTransaction();
        this.provisioned = true;
        JCSystem.commitTransaction();
    }

    public short exportPublicKeyPoint(byte[] outBuf, short outOffset) {
        assertOperational();
        ECPublicKey pub = (ECPublicKey) keyPair.getPublic();
        return pub.getW(outBuf, outOffset);
    }

    /** Package-private ONLY for ChallengeResponse signing inside the secure element. */
    ECPrivateKey getPrivateKeyForSigning() {
        assertOperational();
        return (ECPrivateKey) keyPair.getPrivate();
    }

    public short rotateKeyPair(byte[] authBuf, short authOffset, short authLen, byte[] outBuf, short outOffset) {
        if (revoked) {
            ISOException.throwIt(AppletProtocol.SW_APPLET_REVOKED);
        }
        if (!verifyAuthorizationToken(authBuf, authOffset, authLen)) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        JCSystem.beginTransaction();
        this.keyPair.genKeyPair();
        this.keyVersion++;
        JCSystem.commitTransaction();

        writeIntBE(outBuf, outOffset, this.keyVersion);
        short pubLen = ((ECPublicKey) keyPair.getPublic()).getW(outBuf, (short) (outOffset + 4));
        return (short) (4 + pubLen);
    }

    public void revokePermanently(byte[] authBuf, short authOffset, short authLen) {
        if (!verifyAuthorizationToken(authBuf, authOffset, authLen)) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        JCSystem.beginTransaction();
        this.revoked = true;
        this.provisioned = false;
        ((ECPrivateKey) keyPair.getPrivate()).clearKey();
        JCSystem.commitTransaction();
    }

    public static void writeIntBE(byte[] buf, short offset, int value) {
        buf[offset] = (byte) ((value >>> 24) & 0xFF);
        buf[(short) (offset + 1)] = (byte) ((value >>> 16) & 0xFF);
        buf[(short) (offset + 2)] = (byte) ((value >>> 8) & 0xFF);
        buf[(short) (offset + 3)] = (byte) (value & 0xFF);
    }
}
