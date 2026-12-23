package org.sosc.udca.agent

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject

/**
 * Native Android USB-OTG Device, Descriptor & Mode Inspector.
 * Strictly separates USB discovery from explicit Android UsbManager permission grants.
 * Zero proprietary vendor SDKs bundled into the APK.
 */
class UsbOtgDeviceInspector(private val context: Context) {

    companion object {
        const val ACTION_USB_PERMISSION = "org.sosc.udca.agent.USB_PERMISSION"
    }

    fun inspectAttachedUsbDevices(): JSONArray {
        val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return JSONArray()
        val result = JSONArray()
        for (dev in usbManager.deviceList.values) {
            val hasPerm = try { usbManager.hasPermission(dev) } catch (_: Exception) { false }
            val interfacesJson = JSONArray()
            for (i in 0 until dev.interfaceCount) {
                val intf = dev.getInterface(i)
                interfacesJson.put(
                    JSONObject()
                        .put("id", intf.id)
                        .put("interfaceClass", intf.interfaceClass)
                        .put("interfaceSubclass", intf.interfaceSubclass)
                        .put("interfaceProtocol", intf.interfaceProtocol)
                        .put("endpointCount", intf.endpointCount)
                )
            }
            val vidHex = "0x%04x".format(dev.vendorId)
            val pidHex = "0x%04x".format(dev.productId)
            result.put(
                JSONObject()
                    .put("deviceName", dev.deviceName)
                    .put("vendorIdHex", vidHex)
                    .put("productIdHex", pidHex)
                    .put("deviceClass", dev.deviceClass)
                    .put("manufacturerName", dev.manufacturerName ?: JSONObject.NULL)
                    .put("productName", dev.productName ?: JSONObject.NULL)
                    .put(
                        "serialNumber",
                        if (hasPerm) {
                            try { dev.serialNumber ?: JSONObject.NULL } catch (_: SecurityException) { JSONObject.NULL }
                        } else {
                            JSONObject.NULL
                        }
                    )
                    .put("hasUsbPermission", hasPerm)
                    .put("detectedMode", classifyUsbMode(dev))
                    .put("interfaces", interfacesJson)
            )
        }
        return result
    }

    fun requestUsbPermission(device: UsbDevice): Boolean {
        val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return false
        if (usbManager.hasPermission(device)) return true
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val intent = Intent(ACTION_USB_PERMISSION).setPackage(context.packageName)
        val pi = PendingIntent.getBroadcast(context, device.deviceId, intent, flags)
        usbManager.requestPermission(device, pi)
        return false
    }

    fun requestPermissionsForAttachedDevices(filterMode: String = "all"): JSONObject {
        val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
        val devices = usbManager?.deviceList?.values.orEmpty().toList()
        var promptedCount = 0
        var alreadyGrantedCount = 0
        val matched = JSONArray()
        for (dev in devices) {
            val mode = classifyUsbMode(dev)
            val include = when (filterMode.trim().lowercase()) {
                "serial", "web_serial" -> mode.contains("serial") || mode.contains("cdc_acm") || mode == "generic_usb_device"
                "hid", "web_hid" -> mode == "usb_hid" || mode == "generic_usb_device"
                else -> true
            }
            if (!include) continue
            val granted = requestUsbPermission(dev)
            if (granted) alreadyGrantedCount++ else promptedCount++
            matched.put(
                JSONObject()
                    .put("deviceName", dev.deviceName)
                    .put("vendorIdHex", "0x%04x".format(dev.vendorId))
                    .put("productIdHex", "0x%04x".format(dev.productId))
                    .put("productName", dev.productName ?: JSONObject.NULL)
                    .put("manufacturerName", dev.manufacturerName ?: JSONObject.NULL)
                    .put("detectedMode", mode)
                    .put("hasUsbPermission", granted)
            )
        }
        return JSONObject()
            .put("filterMode", filterMode)
            .put("attachedCount", devices.size)
            .put("matchedCount", matched.length())
            .put("alreadyGrantedCount", alreadyGrantedCount)
            .put("promptedCount", promptedCount)
            .put("devices", matched)
    }

    private fun classifyUsbMode(dev: UsbDevice): String {
        val vid = dev.vendorId
        val pid = dev.productId
        if (vid == 0x05c6 && pid == 0x9008) return "qualcomm_edl_9008"
        if (vid == 0x05c6 && pid == 0x9091) return "qualcomm_diag"
        if (vid == 0x0e8d && (pid == 0x0003 || pid == 0x2000)) return "mediatek_brom_preloader"
        if (vid == 0x04e8 && pid == 0x685d) return "samsung_download_odin"
        if (vid == 0x05ac && (pid == 0x1227 || pid == 0x1281)) return "apple_dfu_recovery"
        if (vid == 0x0403) return "ftdi_usb_serial"
        if (vid == 0x10c4) return "cp210x_usb_serial"
        if (vid == 0x1a86) return "ch340_usb_serial"
        if (vid == 0x067b) return "pl2303_usb_serial"
        for (i in 0 until dev.interfaceCount) {
            val intf = dev.getInterface(i)
            if (intf.interfaceClass == 0xff && intf.interfaceSubclass == 0x42 && intf.interfaceProtocol == 0x01) return "android_adb"
            if (intf.interfaceClass == 0xff && intf.interfaceSubclass == 0x42 && intf.interfaceProtocol == 0x03) return "android_fastboot"
            if (intf.interfaceClass == UsbConstants.USB_CLASS_COMM || intf.interfaceClass == UsbConstants.USB_CLASS_CDC_DATA) return "usb_cdc_acm_serial"
            if (intf.interfaceClass == UsbConstants.USB_CLASS_HID) return "usb_hid"
            if (intf.interfaceClass == UsbConstants.USB_CLASS_STILL_IMAGE) return "mtp_ptp"
        }
        return "generic_usb_device"
    }
}
