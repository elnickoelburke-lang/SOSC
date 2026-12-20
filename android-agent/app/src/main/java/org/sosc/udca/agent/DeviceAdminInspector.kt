package org.sosc.udca.agent

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject

import android.content.pm.ApplicationInfo
import android.provider.Settings
import java.io.File

data class AndroidAdminInspectionReport(
    val packageName: String,
    val deviceOwnerVerified: Boolean,
    val profileOwnerVerified: Boolean,
    val orgOwnedWorkProfileVerified: Boolean,
    val systemAppVerified: Boolean,
    val adbDebuggingEnabled: Boolean,
    val knoxSdkAvailable: Boolean,
    val nativeOmapiServiceSupported: Boolean,
    val suBinaryDetected: Boolean,
    val grantedPermissions: List<String>,
    val missingPermissions: List<String>,
    val ownershipScope: String,
    val notes: String
) {
    fun toJson(): JSONObject {
        return JSONObject()
            .put("packageName", packageName)
            .put("deviceOwnerVerified", deviceOwnerVerified)
            .put("profileOwnerVerified", profileOwnerVerified)
            .put("orgOwnedWorkProfileVerified", orgOwnedWorkProfileVerified)
            .put("systemAppVerified", systemAppVerified)
            .put("adbDebuggingEnabled", adbDebuggingEnabled)
            .put("knoxSdkAvailable", knoxSdkAvailable)
            .put("nativeOmapiServiceSupported", nativeOmapiServiceSupported)
            .put("suBinaryDetected", suBinaryDetected)
            .put("ownershipScope", ownershipScope)
            .put("grantedPermissions", JSONArray(grantedPermissions))
            .put("missingPermissions", JSONArray(missingPermissions))
            .put("notes", notes)
    }
}

/**
 * Inspects real Android privilege environments separately without ever assuming one grants another:
 *  - Device Owner & Profile Owner (android.app.admin.DevicePolicyManager)
 *  - Privileged System App (ApplicationInfo.FLAG_SYSTEM)
 *  - ADB Debugging state (Settings.Global.ADB_ENABLED)
 *  - Samsung Knox SDK presence (reflection only — zero bundled proprietary SDK)
 *  - Native OMAPI UICC System Service (PackageManager.FEATURE_SE_OMAPI_UICC)
 *  - Root/Superuser binary presence (read-only path check)
 */
class DeviceAdminInspector(private val context: Context) {

    fun inspect(): AndroidAdminInspectionReport {
        val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
        val pkg = context.packageName

        val isDeviceOwner = try {
            dpm?.isDeviceOwnerApp(pkg) == true
        } catch (_: Exception) {
            false
        }

        val isProfileOwner = try {
            dpm?.isProfileOwnerApp(pkg) == true
        } catch (_: Exception) {
            false
        }

        val isOrgOwnedWorkProfile = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                dpm?.isOrganizationOwnedDeviceWithManagedProfile == true
            } else {
                false
            }
        } catch (_: Exception) {
            false
        }

        val isSystemApp = try {
            val flags = context.applicationInfo.flags
            (flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        } catch (_: Exception) {
            false
        }

        val adbEnabled = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        } catch (_: Exception) {
            false
        }

        val knoxAvailable = try {
            Class.forName("com.samsung.android.knox.EnterpriseDeviceManager")
            true
        } catch (_: Throwable) {
            false
        }

        val omapiSupported = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                context.packageManager.hasSystemFeature(PackageManager.FEATURE_SE_OMAPI_UICC)
            } else {
                false
            }
        } catch (_: Exception) {
            false
        }

        val suDetected = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su").any {
            try { File(it).exists() } catch (_: Exception) { false }
        }

        val permissionsToCheck = listOf(
            "android.permission.BLUETOOTH_SCAN",
            "android.permission.BLUETOOTH_CONNECT",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.NEARBY_WIFI_DEVICES",
            "android.permission.NFC",
            "android.permission.CAMERA",
            "android.permission.READ_PRIVILEGED_PHONE_STATE"
        )

        val granted = mutableListOf<String>()
        val missing = mutableListOf<String>()
        for (perm in permissionsToCheck) {
            val status = context.checkSelfPermission(perm)
            if (status == PackageManager.PERMISSION_GRANTED) {
                granted.add(perm)
            } else {
                missing.add(perm)
            }
        }

        val scope = when {
            isDeviceOwner -> "device_owner"
            isOrgOwnedWorkProfile -> "org_owned_work_profile"
            isProfileOwner -> "profile_owner"
            isSystemApp -> "system_app"
            else -> "standard_app"
        }

        val notes =
            "Independent Android privilege audit: deviceOwner=$isDeviceOwner, profileOwner=$isProfileOwner, " +
                "systemApp=$isSystemApp, adbEnabled=$adbEnabled, knoxClass=$knoxAvailable, " +
                "omapiUicc=$omapiSupported, suDetected=$suDetected. No privilege implies another."

        return AndroidAdminInspectionReport(
            packageName = pkg,
            deviceOwnerVerified = isDeviceOwner,
            profileOwnerVerified = isProfileOwner,
            orgOwnedWorkProfileVerified = isOrgOwnedWorkProfile,
            systemAppVerified = isSystemApp,
            adbDebuggingEnabled = adbEnabled,
            knoxSdkAvailable = knoxAvailable,
            nativeOmapiServiceSupported = omapiSupported,
            suBinaryDetected = suDetected,
            grantedPermissions = granted,
            missingPermissions = missing,
            ownershipScope = scope,
            notes = notes
        )
    }
}
