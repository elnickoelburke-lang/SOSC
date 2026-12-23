package org.sosc.udca.agent.secureelement

import android.annotation.SuppressLint
import android.os.Build
import android.se.omapi.Channel

/**
 * ISO/IEC 7816-4 APDU framing & response parser matching:
 * - java-card/sosc-applet/AppletProtocol.java
 * - src/core/security/secure-element/SecureElementProtocol.ts
 */
@SuppressLint("NewApi")
object ApduCommandDispatcher {
    const val SOSC_AID_HEX = "A0000008534F534301"
    val SOSC_AID = byteArrayOf(
        0xA0.toByte(), 0x00, 0x00, 0x08, 0x53, 0x4F, 0x53, 0x43, 0x01
    )

    const val CLA_SOSC: Byte = 0x80.toByte()
    const val INS_GET_VERSION: Byte = 0x10
    const val INS_GET_STATUS: Byte = 0x12
    const val INS_GET_PUBLIC_KEY: Byte = 0x20
    const val INS_SIGN_CHALLENGE: Byte = 0x30
    const val INS_VERIFY_PROVISIONING_CRED: Byte = 0x40
    const val INS_ROTATE_KEY: Byte = 0x50
    const val INS_REVOKE_APPLET: Byte = 0x60

    const val SW_OK = 0x9000
    const val SW_APPLET_UNPROVISIONED = 0x6984
    const val SW_APPLET_REVOKED = 0x6999

    data class ApduResult(
        val data: ByteArray,
        val sw: Int,
        val ok: Boolean
    )

    fun buildCommand(cla: Byte, ins: Byte, p1: Byte = 0, p2: Byte = 0, data: ByteArray? = null, le: Byte? = 0): ByteArray {
        val out = ArrayList<Byte>(6 + (data?.size ?: 0))
        out.add(cla)
        out.add(ins)
        out.add(p1)
        out.add(p2)
        if (data != null && data.isNotEmpty()) {
            require(data.size <= 255) { "Short APDU data exceeds 255 bytes" }
            out.add(data.size.toByte())
            for (b in data) out.add(b)
        }
        if (le != null) {
            out.add(le)
        }
        return out.toByteArray()
    }

    fun transmit(channel: Channel, command: ByteArray): ApduResult {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return ApduResult(data = ByteArray(0), sw = 0x6F00, ok = false)
        }
        val raw = channel.transmit(command)
        require(raw.size >= 2) { "Malformed APDU response (< 2 bytes)" }
        val sw1 = raw[raw.size - 2].toInt() and 0xFF
        val sw2 = raw[raw.size - 1].toInt() and 0xFF
        val sw = (sw1 shl 8) or sw2
        val data = raw.copyOfRange(0, raw.size - 2)
        return ApduResult(data = data, sw = sw, ok = sw == SW_OK)
    }

    fun parseIntBE(buf: ByteArray, offset: Int): Int {
        return ((buf[offset].toInt() and 0xFF) shl 24) or
            ((buf[offset + 1].toInt() and 0xFF) shl 16) or
            ((buf[offset + 2].toInt() and 0xFF) shl 8) or
            (buf[offset + 3].toInt() and 0xFF)
    }
}
