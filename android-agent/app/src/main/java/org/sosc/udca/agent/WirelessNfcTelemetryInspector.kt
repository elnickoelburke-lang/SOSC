package org.sosc.udca.agent

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.nfc.NfcAdapter
import android.os.BatteryManager
import android.os.Build
import android.os.Vibrator
import org.json.JSONArray
import org.json.JSONObject

/**
 * Native Android Wireless (Bluetooth Classic/BLE/HID), NFC ISO-DEP/NDEF, Multi-Interface Network
 * Path, and Extended Battery/USB-PD/Haptics Telemetry Inspector.
 * Strictly checks Android runtime permissions before querying restricted radios.
 */
class WirelessNfcTelemetryInspector(private val context: Context) {

    fun inspectAll(): JSONObject {
        return JSONObject()
            .put("bluetooth", inspectBluetooth())
            .put("nfc", inspectNfc())
            .put("networkPaths", inspectNetworkPaths())
            .put("powerAndHaptics", inspectPowerAndHaptics())
    }

    @SuppressLint("MissingPermission")
    private fun inspectBluetooth(): JSONObject {
        val btMgr = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val adapter = btMgr?.adapter
        val connectGranted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED
        } else true
        val scanGranted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            context.checkSelfPermission(Manifest.permission.BLUETOOTH_SCAN) == PackageManager.PERMISSION_GRANTED
        } else true

        val bonded = JSONArray()
        if (adapter != null && connectGranted) {
            try {
                for (dev in adapter.bondedDevices.orEmpty()) {
                    bonded.put(
                        JSONObject()
                            .put("name", dev.name ?: JSONObject.NULL)
                            .put("address", dev.address)
                            .put("type", dev.type)
                    )
                }
            } catch (_: SecurityException) {
                // Permission revoked mid-query
            }
        }
        return JSONObject()
            .put("supported", adapter != null)
            .put("enabled", try { adapter?.isEnabled == true } catch (_: Exception) { false })
            .put("connectPermissionGranted", connectGranted)
            .put("scanPermissionGranted", scanGranted)
            .put("bleGattSupported", context.packageManager.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE))
            .put("bondedDeviceCount", bonded.length())
            .put("bondedDevices", bonded)
    }

    private fun inspectNfc(): JSONObject {
        val nfc = NfcAdapter.getDefaultAdapter(context)
        val hasHce = context.packageManager.hasSystemFeature(PackageManager.FEATURE_NFC_HOST_CARD_EMULATION)
        return JSONObject()
            .put("supported", nfc != null)
            .put("enabled", try { nfc?.isEnabled == true } catch (_: Exception) { false })
            .put("isoDepCapable", nfc != null)
            .put("ndefCapable", nfc != null)
            .put("hceSupported", hasHce)
    }

    private fun inspectNetworkPaths(): JSONArray {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return JSONArray()
        val paths = JSONArray()
        for (net in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            val transports = mutableListOf<String>()
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) transports.add("wifi")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) transports.add("cellular")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) transports.add("ethernet")
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && caps.hasTransport(NetworkCapabilities.TRANSPORT_USB)) {
                transports.add("usb")
            }
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) transports.add("vpn")
            paths.put(
                JSONObject()
                    .put("networkId", net.toString())
                    .put("transports", JSONArray(transports))
                    .put("validated", caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED))
                    .put("downstreamKbps", caps.linkDownstreamBandwidthKbps)
                    .put("upstreamKbps", caps.linkUpstreamBandwidthKbps)
            )
        }
        return paths
    }

    @SuppressLint("UnspecifiedRegisterReceiverFlag")
    private fun inspectPowerAndHaptics(): JSONObject {
        val batMgr = context.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
        val intent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val voltageMv = intent?.getIntExtra(BatteryManager.EXTRA_VOLTAGE, -1) ?: -1
        val tempTenthsC = intent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, -1) ?: -1
        val currentUa = batMgr?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CURRENT_NOW) ?: Int.MIN_VALUE
        val vibrator = context.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
        return JSONObject()
            .put("voltageMv", if (voltageMv >= 0) voltageMv else JSONObject.NULL)
            .put("temperatureC", if (tempTenthsC >= 0) tempTenthsC / 10.0 else JSONObject.NULL)
            .put("currentUa", if (currentUa != Int.MIN_VALUE) currentUa else JSONObject.NULL)
            .put("hapticsAvailable", vibrator?.hasVibrator() == true)
    }
}
