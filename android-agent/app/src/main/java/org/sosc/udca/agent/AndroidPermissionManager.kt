package org.sosc.udca.agent

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraManager
import android.hardware.usb.UsbManager
import android.media.AudioDeviceInfo
import android.media.AudioManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject

/**
 * Native Android OS Permission Manager for SoSC connectivity categories.
 *
 * Maps SoSC connectivity actions (Bluetooth, USB/Serial/HID OTG, Camera, Audio,
 * Location/Nearby Wi-Fi, Sensors, Phone Registration) to real Android runtime
 * permissions and Android UsbManager permission grants.
 */
class AndroidPermissionManager(private val context: Context) {

    fun permissionsForCategory(category: String): List<String> {
        return when (category.trim().lowercase()) {
            "bluetooth", "ble", "web_bluetooth" -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    listOf(
                        Manifest.permission.BLUETOOTH_SCAN,
                        Manifest.permission.BLUETOOTH_CONNECT,
                        Manifest.permission.BLUETOOTH_ADVERTISE
                    )
                } else {
                    listOf(
                        Manifest.permission.ACCESS_FINE_LOCATION,
                        Manifest.permission.ACCESS_COARSE_LOCATION
                    )
                }
            }
            "camera" -> listOf(Manifest.permission.CAMERA)
            "audio", "microphone" -> listOf(Manifest.permission.RECORD_AUDIO)
            "camera_audio", "media", "media_devices" -> listOf(
                Manifest.permission.CAMERA,
                Manifest.permission.RECORD_AUDIO
            )
            "location", "location_wifi", "wifi", "hotspot" -> buildList {
                add(Manifest.permission.ACCESS_FINE_LOCATION)
                add(Manifest.permission.ACCESS_COARSE_LOCATION)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    add(Manifest.permission.NEARBY_WIFI_DEVICES)
                }
            }
            "sensors" -> buildList {
                add(Manifest.permission.BODY_SENSORS)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    add(Manifest.permission.ACTIVITY_RECOGNITION)
                }
            }
            "phone_register", "device_register", "client" -> buildList {
                add(Manifest.permission.READ_PHONE_STATE)
                add(Manifest.permission.ACCESS_FINE_LOCATION)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    add(Manifest.permission.NEARBY_WIFI_DEVICES)
                    add(Manifest.permission.POST_NOTIFICATIONS)
                }
            }
            "notifications" -> buildList {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    add(Manifest.permission.POST_NOTIFICATIONS)
                }
            }
            "all" -> buildList {
                addAll(permissionsForCategory("bluetooth"))
                addAll(permissionsForCategory("camera_audio"))
                addAll(permissionsForCategory("location_wifi"))
                addAll(permissionsForCategory("sensors"))
                addAll(permissionsForCategory("phone_register"))
            }.distinct()
            else -> emptyList()
        }
    }

    fun missingPermissionsForCategory(category: String): List<String> {
        return permissionsForCategory(category).filter { perm ->
            ContextCompat.checkSelfPermission(context, perm) != PackageManager.PERMISSION_GRANTED
        }
    }

    fun isCategoryGranted(category: String): Boolean {
        val perms = permissionsForCategory(category)
        if (perms.isEmpty()) return true
        return perms.all { perm ->
            ContextCompat.checkSelfPermission(context, perm) == PackageManager.PERMISSION_GRANTED
        }
    }

    fun getPermissionsSnapshotJson(): JSONObject {
        val categories = listOf(
            "bluetooth",
            "camera",
            "audio",
            "location_wifi",
            "sensors",
            "phone_register",
            "notifications"
        )
        val catObj = JSONObject()
        for (cat in categories) {
            val required = permissionsForCategory(cat)
            val missing = missingPermissionsForCategory(cat)
            val granted = required.filterNot { it in missing }
            catObj.put(
                cat,
                JSONObject()
                    .put("status", if (missing.isEmpty()) "granted" else "prompt")
                    .put("granted", missing.isEmpty())
                    .put("requiredPermissions", JSONArray(required))
                    .put("grantedPermissions", JSONArray(granted))
                    .put("missingPermissions", JSONArray(missing))
            )
        }

        val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
        val usbDevices = usbManager?.deviceList?.values.orEmpty().toList()
        val usbGrantedCount = usbDevices.count { dev ->
            try {
                usbManager?.hasPermission(dev) == true
            } catch (_: Exception) {
                false
            }
        }
        val usbStatus = when {
            usbDevices.isEmpty() -> "no_device_attached"
            usbGrantedCount == usbDevices.size -> "granted"
            else -> "prompt"
        }
        catObj.put(
            "usb",
            JSONObject()
                .put("status", usbStatus)
                .put("granted", usbDevices.isNotEmpty() && usbGrantedCount == usbDevices.size)
                .put("attachedDeviceCount", usbDevices.size)
                .put("grantedDeviceCount", usbGrantedCount)
        )

        return JSONObject()
            .put("platform", "android_native")
            .put("sdkInt", Build.VERSION.SDK_INT)
            .put("manufacturer", Build.MANUFACTURER)
            .put("model", Build.MODEL)
            .put("canOpenAppSettings", true)
            .put("categories", catObj)
    }

    fun openAppPermissionSettings(): Boolean {
        return try {
            val intent = Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.fromParts("package", context.packageName, null)
            ).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
            true
        } catch (_: Exception) {
            false
        }
    }

    fun inspectNativeCamerasAndAudioJson(): JSONObject {
        val cameraGranted = isCategoryGranted("camera")
        val audioGranted = isCategoryGranted("audio")
        val cameras = JSONArray()
        val audioDevices = JSONArray()

        try {
            val camMgr = context.getSystemService(Context.CAMERA_SERVICE) as? CameraManager
            for (camId in camMgr?.cameraIdList.orEmpty()) {
                val chars = camMgr?.getCameraCharacteristics(camId)
                val facing = when (chars?.get(CameraCharacteristics.LENS_FACING)) {
                    CameraCharacteristics.LENS_FACING_FRONT -> "front"
                    CameraCharacteristics.LENS_FACING_BACK -> "back"
                    CameraCharacteristics.LENS_FACING_EXTERNAL -> "external"
                    else -> "unknown"
                }
                cameras.put(
                    JSONObject()
                        .put("cameraId", camId)
                        .put("name", "Android Camera $camId ($facing)")
                        .put("facing", facing)
                        .put("permissionGranted", cameraGranted)
                )
            }
        } catch (_: Exception) {
            // Camera enumeration restricted or unavailable
        }

        try {
            val audioMgr = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
            val devices = audioMgr?.getDevices(AudioManager.GET_DEVICES_ALL).orEmpty()
            for (dev in devices) {
                audioDevices.put(
                    JSONObject()
                        .put("id", dev.id)
                        .put("name", dev.productName?.toString()?.ifBlank { "Android Audio #${dev.id}" } ?: "Android Audio #${dev.id}")
                        .put("kind", if (dev.isSource) "audioinput" else "audiooutput")
                        .put("deviceType", audioTypeName(dev.type))
                        .put("isInput", dev.isSource)
                        .put("isOutput", dev.isSink)
                        .put("permissionGranted", audioGranted)
                )
            }
        } catch (_: Exception) {
            // Audio enumeration restricted or unavailable
        }

        return JSONObject()
            .put("cameraPermissionGranted", cameraGranted)
            .put("audioPermissionGranted", audioGranted)
            .put("cameras", cameras)
            .put("audioDevices", audioDevices)
    }

    private fun audioTypeName(type: Int): String {
        return when (type) {
            AudioDeviceInfo.TYPE_BUILTIN_MIC -> "builtin_mic"
            AudioDeviceInfo.TYPE_BUILTIN_SPEAKER -> "builtin_speaker"
            AudioDeviceInfo.TYPE_BUILTIN_EARPIECE -> "builtin_earpiece"
            AudioDeviceInfo.TYPE_WIRED_HEADSET -> "wired_headset"
            AudioDeviceInfo.TYPE_WIRED_HEADPHONES -> "wired_headphones"
            AudioDeviceInfo.TYPE_BLUETOOTH_SCO -> "bluetooth_sco"
            AudioDeviceInfo.TYPE_BLUETOOTH_A2DP -> "bluetooth_a2dp"
            AudioDeviceInfo.TYPE_USB_DEVICE -> "usb_audio_device"
            AudioDeviceInfo.TYPE_USB_HEADSET -> "usb_headset"
            else -> "audio_type_$type"
        }
    }
}
