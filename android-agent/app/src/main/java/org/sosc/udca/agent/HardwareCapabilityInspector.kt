package org.sosc.udca.agent

import android.annotation.SuppressLint
import android.app.ActivityManager
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.Sensor
import android.hardware.SensorManager
import android.hardware.camera2.CameraManager
import android.hardware.usb.UsbManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.nfc.NfcAdapter
import android.os.BatteryManager
import android.os.Build
import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONObject
import java.net.Inet4Address
import java.net.NetworkInterface
import kotlin.math.roundToInt

data class AndroidHardwareReport(
    val advertisedUdcaInterfaces: List<String>,
    val capabilityIds: List<String>,
    val freeMemoryMb: Long,
    val totalMemoryMb: Long,
    val memoryUtilizationPct: Double,
    val batteryPct: Int,
    val uptimeSeconds: Long,
    val rawJson: JSONObject
)

/**
 * Live Android Hardware Capability Inspector.
 * Strictly queries genuine Android OS managers and PackageManager hardware feature flags.
 * Zero simulated sensors or fabricated device states; missing hardware is reported as NOT_AVAILABLE.
 */
class HardwareCapabilityInspector(private val context: Context) {

    @SuppressLint("MissingPermission")
    fun inspectLiveHardware(): AndroidHardwareReport {
        val pm = context.packageManager
        val interfaces = mutableListOf("local_cpu", "filesystem_storage")
        val capabilityIds = mutableListOf("cap.android.host.telemetry")

        val hasWifi = pm.hasSystemFeature(PackageManager.FEATURE_WIFI)
        val hasWifiDirect = pm.hasSystemFeature(PackageManager.FEATURE_WIFI_DIRECT)
        val hasWifiAware = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            pm.hasSystemFeature(PackageManager.FEATURE_WIFI_AWARE)
        } else false
        val hasBle = pm.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)
        val hasBluetooth = pm.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH)
        val hasUsbHost = pm.hasSystemFeature(PackageManager.FEATURE_USB_HOST)
        val hasUsbAccessory = pm.hasSystemFeature(PackageManager.FEATURE_USB_ACCESSORY)
        val hasNfc = pm.hasSystemFeature(PackageManager.FEATURE_NFC)
        val hasUwb = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            pm.hasSystemFeature("android.hardware.uwb")
        } else false
        val hasGps = pm.hasSystemFeature(PackageManager.FEATURE_LOCATION_GPS)
        val hasTelephony = pm.hasSystemFeature(PackageManager.FEATURE_TELEPHONY)
        val hasCamera = pm.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)
        val hasMicrophone = pm.hasSystemFeature(PackageManager.FEATURE_MICROPHONE)
        val hasStrongBox = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        } else false

        if (hasWifi) {
            interfaces.add("wifi")
            capabilityIds.add("cap.android.network.wifi")
        }
        if (hasBle) {
            interfaces.add("bluetooth_le")
            capabilityIds.add("cap.android.radio.ble_gatt")
        }
        if (hasUsbHost) {
            interfaces.add("usb_host")
            capabilityIds.add("cap.android.bus.usb_host")
        }
        if (hasTelephony) {
            interfaces.add("cellular")
            capabilityIds.add("cap.android.network.cellular")
        }
        if (hasNfc) capabilityIds.add("cap.android.radio.nfc")
        if (hasUwb) capabilityIds.add("cap.android.radio.uwb")
        if (hasGps) capabilityIds.add("cap.android.location.gnss")
        if (hasCamera) capabilityIds.add("cap.android.media.camera")
        if (hasMicrophone) capabilityIds.add("cap.android.media.microphone")

        // Real SensorManager enumeration
        val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
        val sensors = sensorManager?.getSensorList(Sensor.TYPE_ALL).orEmpty()
        if (sensors.isNotEmpty()) {
            interfaces.add("sensor_bus")
            capabilityIds.add("cap.android.sensors.imu_env")
        }

        // Real USB Host attached devices
        val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
        val usbDevices = try {
            usbManager?.deviceList?.values?.map { dev ->
                JSONObject()
                    .put("deviceName", dev.deviceName)
                    .put("vendorId", dev.vendorId)
                    .put("productId", dev.productId)
                    .put("deviceClass", dev.deviceClass)
            }.orEmpty()
        } catch (_: Exception) {
            emptyList()
        }

        // Real Camera count
        val cameraCount = try {
            val camMgr = context.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
            camMgr?.cameraIdList?.size ?: 0
        } catch (_: Exception) {
            0
        }

        // Real Memory & Battery telemetry
        val actMgr = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        actMgr?.getMemoryInfo(memInfo)
        val totalMemMb = memInfo.totalMem / (1024 * 1024)
        val freeMemMb = memInfo.availMem / (1024 * 1024)
        val memUtilPct = if (totalMemMb > 0) {
            (((totalMemMb - freeMemMb).toDouble() / totalMemMb.toDouble()) * 1000.0).roundToInt() / 10.0
        } else 0.0

        val batMgr = context.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
        val batteryPct = batMgr?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY) ?: -1

        // Real active network transports
        val connMgr = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val activeNet = connMgr?.activeNetwork
        val netCaps = activeNet?.let { connMgr.getNetworkCapabilities(it) }
        val activeTransports = mutableListOf<String>()
        if (netCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true) activeTransports.add("wifi")
        if (netCaps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true) activeTransports.add("cellular")
        if (netCaps?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true) activeTransports.add("ethernet")
        if (netCaps?.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) == true) activeTransports.add("bluetooth")

        val btManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val btEnabled = try { btManager?.adapter?.isEnabled == true } catch (_: SecurityException) { false }
        val wifiMgr = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val wifiEnabled = try { wifiMgr?.isWifiEnabled == true } catch (_: Exception) { false }
        val nfcAdapter = NfcAdapter.getDefaultAdapter(context)

        val uptimeSec = SystemClock.elapsedRealtime() / 1000L
        val lanIpv4 = detectLanIpv4Addresses()

        val usbOtgDetails = try {
            UsbOtgDeviceInspector(context).inspectAttachedUsbDevices()
        } catch (_: Exception) {
            JSONArray()
        }
        val extendedWirelessPower = try {
            WirelessNfcTelemetryInspector(context).inspectAll()
        } catch (_: Exception) {
            JSONObject()
        }

        val raw = JSONObject()
            .put("device", JSONObject()
                .put("manufacturer", Build.MANUFACTURER)
                .put("model", Build.MODEL)
                .put("androidRelease", Build.VERSION.RELEASE)
                .put("sdkInt", Build.VERSION.SDK_INT)
                .put("abis", JSONArray(Build.SUPPORTED_ABIS.toList()))
                .put("cpuCores", Runtime.getRuntime().availableProcessors())
                .put("uptimeSeconds", uptimeSec)
                .put("lanIpv4", JSONArray(lanIpv4))
            )
            .put("telemetry", JSONObject()
                .put("totalMemoryMb", totalMemMb)
                .put("freeMemoryMb", freeMemMb)
                .put("memoryUtilizationPct", memUtilPct)
                .put("batteryPct", if (batteryPct >= 0) batteryPct else JSONObject.NULL)
                .put("activeNetworkTransports", JSONArray(activeTransports))
            )
            .put("hardwareFeatures", JSONObject()
                .put("wifi", if (hasWifi) (if (wifiEnabled) "available_enabled" else "available_disabled") else "not_available")
                .put("wifiDirect", if (hasWifiDirect) "available" else "not_available")
                .put("wifiAware", if (hasWifiAware) "available" else "not_available")
                .put("bluetoothClassic", if (hasBluetooth) (if (btEnabled) "available_enabled" else "available_disabled") else "not_available")
                .put("bluetoothLeGatt", if (hasBle) (if (btEnabled) "available_enabled" else "available_disabled") else "not_available")
                .put("usbHostOtg", if (hasUsbHost) "available" else "not_available")
                .put("usbAccessory", if (hasUsbAccessory) "available" else "not_available")
                .put("nfc", if (hasNfc) (if (nfcAdapter?.isEnabled == true) "available_enabled" else "available_disabled") else "not_available")
                .put("uwb", if (hasUwb) "available" else "not_available")
                .put("gnssGps", if (hasGps) "available" else "not_available")
                .put("cellularTelephony", if (hasTelephony) "available" else "not_available")
                .put("camera", if (hasCamera) "available ($cameraCount sensors)" else "not_available")
                .put("microphone", if (hasMicrophone) "available" else "not_available")
                .put("strongBoxKeystore", if (hasStrongBox) "available" else "not_available")
            )
            .put("attachedUsbDevices", JSONArray(usbDevices))
            .put("usbOtgDescriptors", usbOtgDetails)
            .put("extendedWirelessAndPower", extendedWirelessPower)
            .put("sensorCount", sensors.size)
            .put("sensors", JSONArray(sensors.take(40).map { s ->
                JSONObject()
                    .put("name", s.name)
                    .put("vendor", s.vendor)
                    .put("type", s.stringType)
                    .put("powerMa", s.power)
            }))

        return AndroidHardwareReport(
            advertisedUdcaInterfaces = interfaces.distinct(),
            capabilityIds = capabilityIds.distinct(),
            freeMemoryMb = freeMemMb,
            totalMemoryMb = totalMemMb,
            memoryUtilizationPct = memUtilPct,
            batteryPct = batteryPct,
            uptimeSeconds = uptimeSec,
            rawJson = raw
        )
    }

    private fun detectLanIpv4Addresses(): List<String> {
        val result = mutableListOf<String>()
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return result
            for (iface in ifaces) {
                if (!iface.isUp || iface.isLoopback) continue
                for (addr in iface.inetAddresses) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        addr.hostAddress?.let { result.add(it) }
                    }
                }
            }
        } catch (_: Exception) {
            // Leave empty if interface inspection restricted
        }
        return result
    }
}
