package org.sosc.udca.agent.secureelement

import android.annotation.SuppressLint
import android.os.Build
import android.se.omapi.Channel
import android.se.omapi.Reader
import android.se.omapi.Session
import org.sosc.udca.agent.AndroidResourceArbitrator
import java.io.IOException

/**
 * Manages OMAPI Session and logical Channel lifecycles under local URAL resource
 * arbitration (`secure-element://uicc/slot-1`).
 *
 * Strictly respects GlobalPlatform ARA-M / carrier security restrictions:
 * SecurityException is caught and reported honestly, never bypassed.
 */
@SuppressLint("NewApi")
class UiccSessionManager(
    private val arbitrator: AndroidResourceArbitrator? = null
) {
    sealed class ChannelResult {
        data class Opened(val session: Session, val channel: Channel, val selectResponse: ByteArray) : ChannelResult()
        data class AccessDenied(val reason: String) : ChannelResult()
        data class AppletNotFound(val reason: String) : ChannelResult()
        data class Unavailable(val reason: String) : ChannelResult()
    }

    fun <T> withArbitratedChannel(
        readerInfo: UiccReaderProvider.DiscoveredReaderInfo,
        aidBytes: ByteArray = ApduCommandDispatcher.SOSC_AID,
        requesterSystemId: String = "android.sosc.secure_element",
        priority: Int = 80,
        block: (ChannelResult) -> T
    ): T {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return block(ChannelResult.Unavailable("Android OMAPI requires API 28+ (current API ${Build.VERSION.SDK_INT})."))
        }

        val lease = arbitrator?.requestLease(
            resourceKey = readerInfo.resourceUri,
            holderSubsystem = requesterSystemId,
            priority = priority,
            ttlSeconds = 20,
            purpose = "OMAPI logical channel APDU operation on ${readerInfo.readerId}",
            queueIfBusy = false
        )
        if (arbitrator != null && (lease == null || !lease.granted)) {
            return block(
                ChannelResult.Unavailable(
                    "URAL denied exclusive lease on ${readerInfo.resourceUri}: ${lease?.reason ?: "contended"}"
                )
            )
        }

        var session: Session? = null
        var channel: Channel? = null
        try {
            val reader: Reader = readerInfo.readerRef
                ?: return block(ChannelResult.Unavailable("Reader reference unavailable for ${readerInfo.readerId}"))
            if (!reader.isSecureElementPresent) {
                return block(ChannelResult.Unavailable("UICC card not present in ${readerInfo.readerId}"))
            }

            session = reader.openSession()
            channel = session.openLogicalChannel(aidBytes)
            if (channel == null) {
                return block(
                    ChannelResult.AppletNotFound(
                        "SoSC Java Card applet (AID ${ApduCommandDispatcher.SOSC_AID_HEX}) is not installed on ${readerInfo.readerId}."
                    )
                )
            }
            val selectResp = channel.selectResponse ?: ByteArray(0)
            return block(ChannelResult.Opened(session, channel, selectResp))
        } catch (sec: SecurityException) {
            return block(
                ChannelResult.AccessDenied(
                    "OMAPI GlobalPlatform ARA-M access denied on ${readerInfo.readerId}: ${sec.message ?: "Unauthorized caller certificate"}"
                )
            )
        } catch (io: IOException) {
            return block(ChannelResult.Unavailable("OMAPI I/O failure on ${readerInfo.readerId}: ${io.message}"))
        } catch (ex: NoSuchElementException) {
            return block(
                ChannelResult.AppletNotFound(
                    "SoSC applet AID not found on ${readerInfo.readerId}: ${ex.message}"
                )
            )
        } finally {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                try {
                    channel?.close()
                } catch (_: Exception) {
                }
                try {
                    session?.close()
                } catch (_: Exception) {
                }
            }
            val acquiredLease = lease?.lease
            if (acquiredLease != null && arbitrator != null) {
                arbitrator.releaseLeaseAuthorized(
                    leaseId = acquiredLease.leaseId,
                    actorSubsystem = requesterSystemId,
                    isOperatorAdmin = false
                )
            }
        }
    }
}
