package org.sosc.udca.agent.secureelement

import android.annotation.SuppressLint
import android.os.Build
import android.se.omapi.Reader

/**
 * Dynamically enumerates OMAPI secure element readers (SIM1, SIM2, eSE1, SD1)
 * without assuming that every device or consumer SIM exposes a programmable applet.
 */
@SuppressLint("NewApi")
class UiccReaderProvider(private val omapiManager: OmapiManager) {

    data class DiscoveredReaderInfo(
        val readerId: String,
        val resourceUri: String,
        val slotIndex: Int,
        val elementType: String, // uicc_sim | euicc_esim | embedded_se | external_smartcard
        val cardPresent: Boolean,
        val readerRef: Reader?
    )

    fun enumerateReaders(): List<DiscoveredReaderInfo> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return emptyList()
        val service = omapiManager.connect() ?: return emptyList()
        val readers = try {
            service.readers
        } catch (_: SecurityException) {
            return emptyList()
        } catch (_: Exception) {
            return emptyList()
        }

        return readers.mapIndexed { idx, reader ->
            val name = reader.name ?: "SE_${idx + 1}"
            val upper = name.uppercase()
            val (elementType, slotIndex, resourceUri) = when {
                upper.startsWith("SIM") -> {
                    val slot = upper.removePrefix("SIM").toIntOrNull() ?: (idx + 1)
                    Triple("uicc_sim", slot, "secure-element://uicc/slot-$slot")
                }
                upper.startsWith("ESE") -> {
                    val slot = upper.removePrefix("ESE").toIntOrNull() ?: (idx + 1)
                    Triple("embedded_se", slot, "secure-element://ese/slot-$slot")
                }
                else -> Triple("external_smartcard", idx + 1, "secure-element://se/slot-${idx + 1}")
            }
            val present = try {
                reader.isSecureElementPresent
            } catch (_: Exception) {
                false
            }
            DiscoveredReaderInfo(
                readerId = name,
                resourceUri = resourceUri,
                slotIndex = slotIndex,
                elementType = elementType,
                cardPresent = present,
                readerRef = reader
            )
        }
    }

    fun findReader(readerId: String): DiscoveredReaderInfo? {
        return enumerateReaders().firstOrNull { it.readerId.equals(readerId, ignoreCase = true) }
    }
}
