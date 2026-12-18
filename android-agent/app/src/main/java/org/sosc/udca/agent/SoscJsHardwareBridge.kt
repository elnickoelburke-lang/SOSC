package org.sosc.udca.agent

import android.webkit.JavascriptInterface

/**
 * WebView JavaScript bridge (`window.SoSCNativeAndroid`) exposing live Android hardware
 * capabilities and the device's Ed25519 UDCA v1.1 node manifest/state to the SoSC Console.
 */
class SoscJsHardwareBridge(
    private val identity: NodeIdentityManager,
    private val hardwareInspector: HardwareCapabilityInspector,
    private val resourceArbitrator: AndroidResourceArbitrator,
    private val localServerPort: Int
) {
    @JavascriptInterface
    fun getNodeId(): String = identity.nodeId

    @JavascriptInterface
    fun getLocalAgentPort(): Int = localServerPort

    @JavascriptInterface
    fun getSignedNodeManifestJson(): String {
        val hw = hardwareInspector.inspectLiveHardware()
        return identity.buildSignedManifest(hw).toString()
    }

    @JavascriptInterface
    fun getSignedNodeStateJson(): String {
        val hw = hardwareInspector.inspectLiveHardware()
        return identity.buildSignedStateSnapshot(
            hw,
            resourceArbitrator.getActiveLeasesJson(),
            resourceArbitrator.getContendedResourcesJson()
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
            purpose = purpose
        ).toJson().toString()
    }

    @JavascriptInterface
    fun releaseHardwareLeaseJson(leaseId: String): String {
        val (released, promoted) = resourceArbitrator.releaseLease(leaseId)
        val obj = org.json.JSONObject()
        if (released != null) obj.put("released", released.toJson())
        if (promoted != null) obj.put("promotedLease", promoted.toJson())
        return obj.toString()
    }
}
