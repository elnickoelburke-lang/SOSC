package org.sosc.javacard.identity;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.security.Signature;

/**
 * On-card cryptographic challenge-response signer using ECDSA-with-SHA256.
 * Maintains a strictly monotonic signature counter to defeat replay/rollback attacks.
 */
public final class ChallengeResponse {
    private final Signature ecdsaSigner;
    private int signatureCounter;

    public ChallengeResponse() {
        this.ecdsaSigner = Signature.getInstance(Signature.ALG_ECDSA_SHA_256, false);
        this.signatureCounter = 0;
    }

    public int getSignatureCounter() {
        return signatureCounter;
    }

    /**
     * Signs a 32-byte context-bound challenge digest using the on-card ECDSA P-256 private key.
     * Output layout: [4-byte keyVersion BE][4-byte signatureCounter BE][ASN.1 DER ECDSA signature]
     */
    public short signChallengeDigest(
            CredentialManager credentials,
            byte[] inBuf,
            short inOffset,
            short inLength,
            byte[] outBuf,
            short outOffset
    ) {
        credentials.assertOperational();
        if (inLength != AppletProtocol.CHALLENGE_DIGEST_LEN) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        JCSystem.beginTransaction();
        this.signatureCounter++;
        int currentCounter = this.signatureCounter;
        JCSystem.commitTransaction();

        ecdsaSigner.init(credentials.getPrivateKeyForSigning(), Signature.MODE_SIGN);
        CredentialManager.writeIntBE(outBuf, outOffset, credentials.getKeyVersion());
        CredentialManager.writeIntBE(outBuf, (short) (outOffset + 4), currentCounter);
        short sigLen = ecdsaSigner.sign(inBuf, inOffset, inLength, outBuf, (short) (outOffset + 8));
        return (short) (8 + sigLen);
    }
}
