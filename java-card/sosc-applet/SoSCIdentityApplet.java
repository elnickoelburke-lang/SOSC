package org.sosc.javacard.identity;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

/**
 * SoSC UICC/SIM Java Card Identity Applet (v1.0.0).
 *
 * Deliberately minimal cryptographic trust anchor:
 * - Maintains card-specific non-exportable ECDSA P-256 identity
 * - Signs fresh context-bound challenges with monotonic counter
 * - Verifies provisioning/rotation/revocation credentials
 * - Reports applet & protocol version and security status
 *
 * Does NOT run SoSC coordination, URAL scheduling, or SAIE ML on card.
 */
public final class SoSCIdentityApplet extends Applet {
    private final CredentialManager credentials;
    private final ChallengeResponse challengeResponse;

    private SoSCIdentityApplet(byte[] bArray, short bOffset, byte bLength) {
        byte aidLen = bArray[bOffset];
        short infoOffset = (short) (bOffset + 1 + aidLen);
        byte infoLen = bArray[infoOffset];
        short paramsOffset = (short) (infoOffset + 1 + infoLen);
        byte paramsLen = bArray[paramsOffset];

        // Provisioning secret must be passed in install parameters (32 bytes)
        this.credentials = new CredentialManager(bArray, (short) (paramsOffset + 1), paramsLen);
        this.challengeResponse = new ChallengeResponse();
        register();
    }

    public static void install(byte[] bArray, short bOffset, byte bLength) {
        new SoSCIdentityApplet(bArray, bOffset, bLength);
    }

    @Override
    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }

        byte[] buf = apdu.getBuffer();
        byte cla = buf[ISO7816.OFFSET_CLA];
        byte ins = buf[ISO7816.OFFSET_INS];

        // Mask logical channel bits (bits 0..1) per ISO 7816-4 / GlobalPlatform
        if ((byte) (cla & (byte) 0xFC) != AppletProtocol.CLA_SOSC) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }

        switch (ins) {
            case AppletProtocol.INS_GET_VERSION:
                handleGetVersion(apdu, buf);
                break;
            case AppletProtocol.INS_GET_STATUS:
                handleGetStatus(apdu, buf);
                break;
            case AppletProtocol.INS_GET_PUBLIC_KEY:
                handleGetPublicKey(apdu, buf);
                break;
            case AppletProtocol.INS_SIGN_CHALLENGE:
                handleSignChallenge(apdu, buf);
                break;
            case AppletProtocol.INS_VERIFY_PROVISIONING_CRED:
                handleVerifyProvisioning(apdu, buf);
                break;
            case AppletProtocol.INS_ROTATE_KEY:
                handleRotateKey(apdu, buf);
                break;
            case AppletProtocol.INS_REVOKE_APPLET:
                handleRevokeApplet(apdu, buf);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    private void handleGetVersion(APDU apdu, byte[] buf) {
        short len = (short) AppletProtocol.VERSION_BYTES.length;
        Util.arrayCopyNonAtomic(AppletProtocol.VERSION_BYTES, (short) 0, buf, (short) 0, len);
        apdu.setOutgoingAndSend((short) 0, len);
    }

    private void handleGetStatus(APDU apdu, byte[] buf) {
        buf[0] = credentials.isProvisioned() ? (byte) 0x01 : (byte) 0x00;
        buf[1] = credentials.isRevoked() ? (byte) 0x01 : (byte) 0x00;
        CredentialManager.writeIntBE(buf, (short) 2, credentials.getKeyVersion());
        CredentialManager.writeIntBE(buf, (short) 6, challengeResponse.getSignatureCounter());
        apdu.setOutgoingAndSend((short) 0, (short) 10);
    }

    private void handleGetPublicKey(APDU apdu, byte[] buf) {
        short len = credentials.exportPublicKeyPoint(buf, (short) 0);
        apdu.setOutgoingAndSend((short) 0, len);
    }

    private void handleSignChallenge(APDU apdu, byte[] buf) {
        short lc = apdu.setIncomingAndReceive();
        byte[] challengeCopy = new byte[lc];
        Util.arrayCopyNonAtomic(buf, ISO7816.OFFSET_CDATA, challengeCopy, (short) 0, lc);
        short outLen = challengeResponse.signChallengeDigest(
                credentials, challengeCopy, (short) 0, lc, buf, (short) 0
        );
        apdu.setOutgoingAndSend((short) 0, outLen);
    }

    private void handleVerifyProvisioning(APDU apdu, byte[] buf) {
        short lc = apdu.setIncomingAndReceive();
        credentials.verifyAndProvision(buf, ISO7816.OFFSET_CDATA, lc);
        buf[0] = (byte) 0x01;
        apdu.setOutgoingAndSend((short) 0, (short) 1);
    }

    private void handleRotateKey(APDU apdu, byte[] buf) {
        short lc = apdu.setIncomingAndReceive();
        byte[] tokenCopy = new byte[lc];
        Util.arrayCopyNonAtomic(buf, ISO7816.OFFSET_CDATA, tokenCopy, (short) 0, lc);
        short outLen = credentials.rotateKeyPair(tokenCopy, (short) 0, lc, buf, (short) 0);
        apdu.setOutgoingAndSend((short) 0, outLen);
    }

    private void handleRevokeApplet(APDU apdu, byte[] buf) {
        short lc = apdu.setIncomingAndReceive();
        credentials.revokePermanently(buf, ISO7816.OFFSET_CDATA, lc);
        buf[0] = (byte) 0x01;
        apdu.setOutgoingAndSend((short) 0, (short) 1);
    }
}
