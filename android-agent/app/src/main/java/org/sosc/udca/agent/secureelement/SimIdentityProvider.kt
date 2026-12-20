package org.sosc.udca.agent.secureelement

import android.util.Base64

/**
 * Hardware-backed SIM/UICC identity & challenge-response provider via OMAPI.
 *
 * Strictly separate from Android Keystore device identity (`SdimKeystoreProvider`)
 * so that swapping a SIM between Android devices never silently transfers device trust.
 */
class SimIdentityProvider(
    private val readerProvider: UiccReaderProvider,
    private val sessionManager: UiccSessionManager
) {
    data class AppletStatusInfo(
        val appletVersion: String,
        val protocolVersion: String,
        val provisioned: Boolean,
        val revoked: Boolean,
        val keyVersion: Int,
        val signatureCounter: Int
    )

    data class SignChallengeOutput(
        val succeeded: Boolean,
        val keyVersion: Int = 0,
        val signatureCounter: Int = 0,
        val signatureDerBase64: String? = null,
        val error: String? = null
    )

    fun readAppletStatus(readerId: String): AppletStatusInfo? {
        val reader = readerProvider.findReader(readerId) ?: return null
        return sessionManager.withArbitratedChannel(reader) { res ->
            if (res !is UiccSessionManager.ChannelResult.Opened) return@withArbitratedChannel null
            val verRes = ApduCommandDispatcher.transmit(
                res.channel,
                ApduCommandDispatcher.buildCommand(ApduCommandDispatcher.CLA_SOSC, ApduCommandDispatcher.INS_GET_VERSION)
            )
            val stRes = ApduCommandDispatcher.transmit(
                res.channel,
                ApduCommandDispatcher.buildCommand(ApduCommandDispatcher.CLA_SOSC, ApduCommandDispatcher.INS_GET_STATUS)
            )
            if (!verRes.ok || !stRes.ok || stRes.data.size < 10) return@withArbitratedChannel null
            val parts = String(verRes.data, Charsets.UTF_8).split("|")
            AppletStatusInfo(
                appletVersion = parts.getOrElse(0) { "1.0.0" },
                protocolVersion = parts.getOrElse(1) { "1.0.0" },
                provisioned = stRes.data[0].toInt() == 1,
                revoked = stRes.data[1].toInt() == 1,
                keyVersion = ApduCommandDispatcher.parseIntBE(stRes.data, 2),
                signatureCounter = ApduCommandDispatcher.parseIntBE(stRes.data, 6)
            )
        }
    }

    fun readPublicKeyBase64(readerId: String): String? {
        val reader = readerProvider.findReader(readerId) ?: return null
        return sessionManager.withArbitratedChannel(reader) { res ->
            if (res !is UiccSessionManager.ChannelResult.Opened) return@withArbitratedChannel null
            val pkRes = ApduCommandDispatcher.transmit(
                res.channel,
                ApduCommandDispatcher.buildCommand(ApduCommandDispatcher.CLA_SOSC, ApduCommandDispatcher.INS_GET_PUBLIC_KEY)
            )
            if (!pkRes.ok || pkRes.data.isEmpty()) return@withArbitratedChannel null
            Base64.encodeToString(pkRes.data, Base64.NO_WRAP)
        }
    }

    fun signContextDigest(readerId: String, contextDigest32: ByteArray): SignChallengeOutput {
        if (contextDigest32.size != 32) {
            return SignChallengeOutput(succeeded = false, error = "Context digest must be exactly 32 bytes (SHA-256).")
        }
        val reader = readerProvider.findReader(readerId)
            ?: return SignChallengeOutput(succeeded = false, error = "Reader $readerId not found.")

        return sessionManager.withArbitratedChannel(reader) { res ->
            when (res) {
                is UiccSessionManager.ChannelResult.AccessDenied ->
                    SignChallengeOutput(succeeded = false, error = res.reason)
                is UiccSessionManager.ChannelResult.AppletNotFound ->
                    SignChallengeOutput(succeeded = false, error = res.reason)
                is UiccSessionManager.ChannelResult.Unavailable ->
                    SignChallengeOutput(succeeded = false, error = res.reason)
                is UiccSessionManager.ChannelResult.Opened -> {
                    val signRes = ApduCommandDispatcher.transmit(
                        res.channel,
                        ApduCommandDispatcher.buildCommand(
                            ApduCommandDispatcher.CLA_SOSC,
                            ApduCommandDispatcher.INS_SIGN_CHALLENGE,
                            data = contextDigest32
                        )
                    )
                    if (!signRes.ok || signRes.data.size < 10) {
                        SignChallengeOutput(
                            succeeded = false,
                            error = "SIGN_CHALLENGE failed with SW=0x${signRes.sw.toString(16).uppercase()}"
                        )
                    } else {
                        val keyVer = ApduCommandDispatcher.parseIntBE(signRes.data, 0)
                        val counter = ApduCommandDispatcher.parseIntBE(signRes.data, 4)
                        val sigDer = signRes.data.copyOfRange(8, signRes.data.size)
                        SignChallengeOutput(
                            succeeded = true,
                            keyVersion = keyVer,
                            signatureCounter = counter,
                            signatureDerBase64 = Base64.encodeToString(sigDer, Base64.NO_WRAP)
                        )
                    }
                }
            }
        }
    }
}
