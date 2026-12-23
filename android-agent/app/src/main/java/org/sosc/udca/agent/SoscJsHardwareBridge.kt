package org.sosc.udca.agent

import android.webkit.JavascriptInterface
import org.json.JSONArray
import org.json.JSONObject

/**
 * WebView JavaScript bridge (`window.SoSCNativeAndroid`) exposing live Android hardware
 * capabilities, native Android OS permission manager prompts, USB-OTG / Serial / HID
 * permission requests, native Bluetooth & Camera/Audio inspection, Ed25519 UDCA v1.1
 * node manifest/state, enrolled peer management, and durable hardware resource arbitration.
 */
class SoscJsHardwareBridge(
    private val identity: NodeIdentityManager,
    private val hardwareInspector: HardwareCapabilityInspector,
    private val resourceArbitrator: AndroidResourceArbitrator,
    private val peerTrustStore: AndroidPeerTrustStore,
    private val localServerPort: Int,
    private val permissionManager: AndroidPermissionManager? = null,
    private val onRequestPermissionCategory: ((String) -> JSONObject)? = null,
    private val onScanNativeBluetooth: (() -> JSONObject)? = null,
    private val onScanNativeUsb: ((String) -> JSONObject)? = null,
    private val onScanNativeMedia: (() -> JSONObject)? = null
) {
    @JavascriptInterface
    fun getNodeId(): String = identity.nodeId

    @JavascriptInterface
    fun getLocalAgentPort(): Int = localServerPort

    @JavascriptInterface
    fun getPermissionStatusJson(): String {
        val snapshot = permissionManager?.getPermissionsSnapshotJson() ?: JSONObject()
            .put("platform", "android_native")
            .put("canOpenAppSettings", false)
            .put("categories", JSONObject())
        return snapshot.toString()
    }

    /**
     * Triggers the real native Android OS runtime permission popup (Bluetooth, Camera, Audio,
     * Location/Nearby Wi-Fi, Phone Registration, All) or Android UsbManager permission popup
     * (USB / USB-Serial / USB-HID OTG peripherals).
     */
    @JavascriptInterface
    fun requestPermissionsForCategory(category: String): String {
        val result = onRequestPermissionCategory?.invoke(category) ?: JSONObject()
            .put("category", category)
            .put("prompted", false)
            .put("error", "Native permission host callback is not attached.")
        return result.toString()
    }

    @JavascriptInterface
    fun openSystemPermissionSettings(): Boolean {
        return permissionManager?.openAppPermissionSettings() == true
    }

    @JavascriptInterface
    fun scanNativeBluetoothJson(): String {
        val result = onScanNativeBluetooth?.invoke() ?: JSONObject()
            .put("supported", false)
            .put("error", "Native Bluetooth scanner is not attached.")
        return result.toString()
    }

    @JavascriptInterface
    fun scanNativeUsbDevicesJson(filterMode: String): String {
        val result = onScanNativeUsb?.invoke(filterMode) ?: JSONObject()
            .put("attachedCount", 0)
            .put("matchedCount", 0)
            .put("devices", JSONArray())
        return result.toString()
    }

    @JavascriptInterface
    fun scanNativeMediaDevicesJson(): String {
        val result = onScanNativeMedia?.invoke() ?: JSONObject()
            .put("cameraPermissionGranted", false)
            .put("audioPermissionGranted", false)
            .put("cameras", JSONArray())
            .put("audioDevices", JSONArray())
        return result.toString()
    }

    @JavascriptInterface
    fun getSignedNodeManifestJson(): String {
        val hw = hardwareInspector.inspectLiveHardware()
        return identity.buildSignedManifest(hw).toString()
    }

    @JavascriptInterface
    fun getSdimSummaryJson(): String {
        return identity.buildSdimSummaryJson().toString()
    }

    @JavascriptInterface
    fun getSignedNodeStateJson(): String {
        val hw = hardwareInspector.inspectLiveHardware()
        return identity.buildSignedStateSnapshot(
            hw,
            resourceArbitrator.getActiveLeasesJson(),
            resourceArbitrator.getContendedResourcesJson(),
            peerTrustStore.listPeerIdsJson()
        ).toString()
    }

    @JavascriptInterface
    fun getLiveHardwareReportJson(): String {
        return hardwareInspector.inspectLiveHardware().rawJson.toString()
    }

    @JavascriptInterface
    fun getResourceArbitrationStateJson(): String {
        return resourceArbitrator.exportStateJson().toString()
    }

    @JavascriptInterface
    fun listEnrolledPeersJson(): String {
        val arr = JSONArray()
        peerTrustStore.listPeers().forEach { arr.put(it.toJson()) }
        return arr.toString()
    }

    @JavascriptInterface
    fun enrollVerifiedPeerManifestJson(manifestJson: String): String {
        return try {
            val enrolled = peerTrustStore.enrollVerifiedPeer(JSONObject(manifestJson), identity.nodeId)
            JSONObject().put("enrolled", true).put("peer", enrolled.toJson()).toString()
        } catch (e: Exception) {
            JSONObject().put("enrolled", false).put("error", e.message ?: "Enrollment failed").toString()
        }
    }

    @JavascriptInterface
    fun requestHardwareLeaseJson(
        resourceKey: String,
        holderSubsystem: String,
        priority: Int,
        ttlSeconds: Int,
        purpose: String
    ): String {
        return resourceArbitrator.requestLease(
            resourceKey = resourceKey,
            holderSubsystem = holderSubsystem,
            priority = priority,
            ttlSeconds = ttlSeconds,
            purpose = purpose,
            holderNodeId = identity.nodeId
        ).toJson().toString()
    }

    @JavascriptInterface
    fun releaseHardwareLeaseJson(leaseId: String, actorSubsystem: String): String {
        val res = resourceArbitrator.releaseLeaseAuthorized(
            leaseId = leaseId,
            actorSubsystem = actorSubsystem.ifBlank { null },
            isOperatorAdmin = false
        )
        val obj = JSONObject()
            .put("allowed", res.allowed)
            .put("message", res.message)
        if (res.lease != null) obj.put("released", res.lease.toJson())
        if (res.promotedLease != null) obj.put("promotedLease", res.promotedLease.toJson())
        if (res.errorCode != null) obj.put("errorCode", res.errorCode)
        return obj.toString()
    }

    @JavascriptInterface
    fun acknowledgeHardwareFenceJson(
        resourceKey: String,
        leaseId: String,
        physicalHandleReleased: Boolean
    ): String {
        val ok = resourceArbitrator.acknowledgeHardwareFence(
            resourceKey = resourceKey,
            leaseId = leaseId.ifBlank { null },
            physicalHandleReleased = physicalHandleReleased
        )
        return JSONObject()
            .put("acknowledged", ok)
            .put("resourceKey", resourceKey)
            .put("physicalHandleReleased", physicalHandleReleased)
            .toString()
    }
}
