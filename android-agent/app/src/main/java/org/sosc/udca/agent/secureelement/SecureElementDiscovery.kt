package org.sosc.udca.agent.secureelement

import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant

/**
 * Stage 1 Read-Only Secure Element Discovery Report builder for Android OMAPI.
 *
 * Honestly distinguishes:
 * - Consumer SIM where OMAPI denies access (ARA-M) or no SoSC applet is installed
 * - Programmable development UICC with provisioned SoSC Java Card applet
 * - eUICC / eSE readers when exposed by the Android hardware HAL
 */
class SecureElementDiscovery(
    private val omapiManager: OmapiManager,
    private val readerProvider: UiccReaderProvider,
    private val sessionManager: UiccSessionManager
) {
    fun buildDiscoveryReportJson(): JSONObject {
        val support = omapiManager.checkPlatformSupport()
        val readers = readerProvider.enumerateReaders()
        val readersArr = JSONArray()

        for (r in readers) {
            var accessState = if (!r.cardPresent) "card_absent" else "unavailable"
            var appletSelected = false
            var appletVersion: String? = null
            var protocolVersion: String? = null
            var note = ""

            if (r.cardPresent) {
                sessionManager.withArbitratedChannel(r) { res ->
                    when (res) {
                        is UiccSessionManager.ChannelResult.Opened -> {
                            accessState = "accessible_applet_ready"
                            appletSelected = true
                            val ver = ApduCommandDispatcher.transmit(
                                res.channel,
                                ApduCommandDispatcher.buildCommand(
                                    ApduCommandDispatcher.CLA_SOSC,
                                    ApduCommandDispatcher.INS_GET_VERSION
                                )
                            )
                            if (ver.ok) {
                                val parts = String(ver.data, Charsets.UTF_8).split("|")
                                appletVersion = parts.getOrElse(0) { "1.0.0" }
                                protocolVersion = parts.getOrElse(1) { "1.0.0" }
                            }
                            note = "SoSC Java Card applet selected over Android OMAPI logical channel."
                        }
                        is UiccSessionManager.ChannelResult.AccessDenied -> {
                            accessState = "omapi_access_denied_ara_m"
                            note = res.reason
                        }
                        is UiccSessionManager.ChannelResult.AppletNotFound -> {
                            accessState = "accessible_no_sosc_applet"
                            note = res.reason
                        }
                        is UiccSessionManager.ChannelResult.Unavailable -> {
                            accessState = "unavailable"
                            note = res.reason
                        }
                    }
                }
            } else {
                note = "No SIM/UICC card inserted in ${r.readerId}."
            }

            readersArr.put(
                JSONObject().apply {
                    put("readerId", r.readerId)
                    put("resourceUri", r.resourceUri)
                    put("displayName", "Android OMAPI ${r.readerId}")
                    put("slotIndex", r.slotIndex)
                    put("elementType", r.elementType)
                    put("verificationEnvironment", "physical_hardware")
                    put("cardPresent", r.cardPresent)
                    put("omapiSupported", support.omapiAvailable)
                    put("accessState", accessState)
                    put("appletSelected", appletSelected)
                    if (appletSelected) {
                        put("appletAidHex", ApduCommandDispatcher.SOSC_AID_HEX)
                        put("appletVersion", appletVersion ?: "1.0.0")
                        put("protocolVersion", protocolVersion ?: "1.0.0")
                    }
                    put("carrierOrIssuerNote", note)
                    put("discoveredAt", Instant.now().toString())
                }
            )
        }

        return JSONObject().apply {
            put("omapiAvailable", support.omapiAvailable)
            put("uiccFeatureDeclared", support.uiccFeatureDeclared)
            put("eseFeatureDeclared", support.eseFeatureDeclared)
            put("serviceConnected", support.serviceConnected)
            put("platformNote", support.note)
            put("readers", readersArr)
            put("discoveredAt", Instant.now().toString())
        }
    }
}
