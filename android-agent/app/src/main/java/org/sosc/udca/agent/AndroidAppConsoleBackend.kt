package org.sosc.udca.agent

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.time.Instant
import java.util.UUID

/**
 * Self-contained on-device SoSC UIF v1.0 Console Backend for the standalone Android APK.
 *
 * Allows the bundled SoSC React application served from `http://127.0.0.1:7474/` to run as a
 * complete, standalone Android app with live on-device hardware telemetry, native Android
 * permission dialogs, persistent discovered systems & capabilities, and local UDCA/SDIM state.
 */
class AndroidAppConsoleBackend(
    private val identity: NodeIdentityManager,
    private val resourceArbitrator: AndroidResourceArbitrator,
    private val peerTrustStore: AndroidPeerTrustStore,
    private val deviceAdminProvider: () -> AndroidAdminInspectionReport,
    private val storageFile: File? = null
) {
    private val registeredSystems = linkedMapOf<String, JSONObject>()
    private val discoveryHistory = mutableListOf<JSONObject>()
    private val auditLog = mutableListOf<JSONObject>()

    init {
        hydrateFromDisk()
    }

    @Synchronized
    fun handleApiRequest(
        method: String,
        path: String,
        requestBody: String,
        hw: AndroidHardwareReport
    ): Pair<Int, JSONObject>? {
        val nowIso = Instant.now().toString()
        val dev = hw.rawJson.optJSONObject("device") ?: JSONObject()
        val tel = hw.rawJson.optJSONObject("telemetry") ?: JSONObject()
        val modelLabel = "${dev.optString("manufacturer", "Android")} ${dev.optString("model", "Device")}".trim()

        if (method == "GET" && path == "/api/v1/auth/status") {
            return 200 to JSONObject()
                .put("mode", "claimed_password")
                .put("authenticated", true)
                .put("operatorId", "android-device-owner")
                .put("claimedOperatorId", "android-device-owner")
                .put("sessionExpiresAt", Instant.now().plusSeconds(86400).toString())
        }

        if (method == "POST" && (path == "/api/v1/auth/logout" || path == "/api/v1/auth/login" || path == "/api/v1/auth/claim")) {
            return 200 to JSONObject()
                .put("authenticated", true)
                .put("loggedOut", false)
                .put("operatorId", "android-device-owner")
                .put("token", peerTrustStore.localAgentToken)
                .put("mode", "claimed_password")
                .put("expiresAt", Instant.now().plusSeconds(86400).toString())
        }

        if (method == "GET" && path == "/api/v1/overview") {
            val sysList = buildSystemsList(hw)
            val capList = buildCapabilitiesList(hw)
            val activeLeases = resourceArbitrator.getActiveLeasesJson().length()
            val peers = peerTrustStore.listPeers()

            val overview = JSONObject()
                .put(
                    "framework",
                    JSONObject()
                        .put("name", "SoSC Android Standalone")
                        .put("version", "1.1.0")
                        .put("usicVersion", "1.0.0")
                        .put("operationalStatus", "operational")
                        .put("hostPlatform", "android-${dev.optString("androidRelease", "native")}")
                        .put("hostname", modelLabel)
                        .put("storageDriver", "android-local-json")
                        .put("nodeVersion", "Android API ${dev.optInt("sdkInt", 0)}")
                )
                .put(
                    "counts",
                    JSONObject()
                        .put("registeredSystems", sysList.length())
                        .put("connectedSystems", sysList.length())
                        .put("localHostSystems", 1)
                        .put("remoteNetworkSystems", peers.size)
                        .put("externalSdkSystems", 0)
                        .put("totalCapabilities", capList.length())
                        .put("verifiedCapabilities", capList.length())
                        .put("availableCapabilities", capList.length())
                        .put("activeConnectors", hw.advertisedUdcaInterfaces.size)
                        .put("totalConnectors", hw.advertisedUdcaInterfaces.size)
                        .put("healthySystems", sysList.length())
                )
                .put(
                    "communication",
                    JSONObject()
                        .put("totalMessages", 0)
                        .put("controlPlaneMessages", 0)
                        .put("dataPlaneMessages", 0)
                )
                .put(
                    "security",
                    JSONObject()
                        .put("activeGrants", sysList.length())
                        .put("pendingRequests", 0)
                        .put("deniedChecks", 0)
                )
                .put(
                    "orchestration",
                    JSONObject()
                        .put("verifiedWorkflows", 0)
                        .put("awaitingApproval", 0)
                        .put("failedWorkflows", 0)
                )
                .put(
                    "hybrid",
                    JSONObject()
                        .put("centralCoordinatorReachable", false)
                        .put("peerNodesCount", peers.size)
                        .put("operatingMode", "local_android_autonomous")
                )
                .put(
                    "cab",
                    JSONObject()
                        .put("localNodeId", identity.nodeId)
                        .put("operatingMode", "autonomous_android")
                        .put(
                            "observedEnvironment",
                            JSONObject()
                                .put("localCpuLoad1m", 0)
                                .put("localCpuCount", dev.optInt("cpuCores", Runtime.getRuntime().availableProcessors()))
                                .put("localMemoryUtilizationPct", hw.memoryUtilizationPct)
                                .put("registeredResources", 7)
                                .put("activeLeases", activeLeases)
                                .put("queuedWaiters", 0)
                                .put("onlinePeers", peers.size)
                                .put("fencedResources", JSONArray())
                        )
                        .put(
                            "predictiveIntelligence",
                            JSONObject()
                                .put("highestConnectivityRisk", 0.0)
                                .put("highestShortageRisk", if (hw.memoryUtilizationPct > 85.0) 0.5 else 0.0)
                        )
                        .put("anticipatoryRecommendations", JSONArray())
                )
                .put("recentAudits", JSONArray(auditLog.take(15)))
                .put("recentPlans", JSONArray())
            return 200 to overview
        }

        if (method == "GET" && path == "/api/v1/registry/systems") {
            return 200 to JSONObject().put("systems", buildSystemsList(hw))
        }

        if (method == "POST" && path == "/api/v1/registry/systems") {
            val req = parseJsonObject(requestBody)
            val contract = req.optJSONObject("contract") ?: req
            val sysId = contract.optString("systemId", "").trim().ifBlank { "sys.android.${UUID.randomUUID().toString().substring(0, 8)}" }
            val record = JSONObject()
                .put("systemId", sysId)
                .put("name", contract.optString("name", sysId))
                .put("classification", contract.optString("classification", "hardware_device"))
                .put("origin", "android_native")
                .put("status", "connected")
                .put("health", "healthy")
                .put("endpointUri", contract.optJSONObject("endpoints")?.optString("primary", "android://local") ?: "android://local")
                .put("registeredAt", nowIso)
                .put("contract", contract)
            registeredSystems[sysId] = record
            recordAudit("register_system", "registry", sysId, "allowed")
            persistToDisk()
            return 201 to JSONObject().put("system", record)
        }

        if (method == "DELETE" && path.startsWith("/api/v1/registry/systems/")) {
            val sysId = path.removePrefix("/api/v1/registry/systems/")
            val removed = registeredSystems.remove(sysId) != null
            if (removed) persistToDisk()
            return 200 to JSONObject().put("removed", removed).put("systemId", sysId)
        }

        if (method == "GET" && path == "/api/v1/capabilities") {
            return 200 to JSONObject().put("capabilities", buildCapabilitiesList(hw))
        }

        if (method == "GET" && path == "/api/v1/discovery/history") {
            return 200 to JSONObject().put("history", JSONArray(discoveryHistory.take(40)))
        }

        if (method == "POST" && path == "/api/v1/discovery/local-host") {
            val phoneId = "sys.android.${identity.nodeId.replace(":", "-")}"
            val cand = JSONObject()
                .put("systemId", phoneId)
                .put("name", "$modelLabel (Native Android)")
                .put("classification", "edge_node")
                .put("connectorCategory", "android")
                .put("endpointUri", "http://127.0.0.1:7474")
                .put("origin", "local_host")
                .put("alreadyRegistered", registeredSystems.containsKey(phoneId))
                .put(
                    "liveDetails",
                    JSONObject()
                        .put("androidRelease", dev.optString("androidRelease", "unknown"))
                        .put("sdkInt", dev.optInt("sdkInt", 0))
                        .put("cpuCores", dev.optInt("cpuCores", 0))
                        .put("batteryPct", tel.opt("batteryPct") ?: JSONObject.NULL)
                        .put("freeMemoryMb", hw.freeMemoryMb)
                        .put("totalMemoryMb", hw.totalMemoryMb)
                        .put("capabilities", hw.capabilityIds.size)
                )
            val event = JSONObject()
                .put("discoveryId", "disc_${UUID.randomUUID().toString().substring(0, 8)}")
                .put("mode", "local_host")
                .put("source", "Android Native Hardware Inspector ($modelLabel)")
                .put("probeSucceeded", true)
                .put("notes", "Inspected local Android host ($modelLabel): ${hw.capabilityIds.size} live hardware capabilities, ${hw.freeMemoryMb}/${hw.totalMemoryMb} MB RAM free.")
                .put("discoveredSystems", JSONArray().put(cand))
                .put("timestamp", nowIso)
            discoveryHistory.add(0, event)
            recordAudit("discover_local_host", "discovery", phoneId, "success")
            persistToDisk()
            return 200 to event
        }

        if (method == "POST" && path == "/api/v1/discovery/browser-hardware") {
            val req = parseJsonObject(requestBody)
            val rawDevices = req.optJSONArray("devices") ?: JSONArray()
            val discoveredArr = JSONArray()
            for (i in 0 until rawDevices.length()) {
                val d = rawDevices.optJSONObject(i) ?: continue
                val sysId = d.optString("systemId", "sys.hw.${UUID.randomUUID().toString().substring(0, 8)}")
                val enriched = JSONObject(d.toString())
                    .put("origin", "android_native")
                    .put("alreadyRegistered", registeredSystems.containsKey(sysId))
                discoveredArr.put(enriched)
            }
            val event = JSONObject()
                .put("discoveryId", "disc_${UUID.randomUUID().toString().substring(0, 8)}")
                .put("mode", "browser_hardware")
                .put("source", req.optString("source", "Native Android Hardware Scan"))
                .put("probeSucceeded", true)
                .put("notes", req.optString("notes", "Discovered ${discoveredArr.length()} live device(s) via Android hardware bridge."))
                .put("discoveredSystems", discoveredArr)
                .put("timestamp", nowIso)
            discoveryHistory.add(0, event)
            recordAudit("discover_hardware", "discovery", req.optString("channel", "android"), "success")
            persistToDisk()
            return 201 to event
        }

        if (method == "POST" && path == "/api/v1/discovery/register") {
            val req = parseJsonObject(requestBody)
            val sysId = req.optString("systemId", "sys.android.${UUID.randomUUID().toString().substring(0, 8)}")
            val rec = JSONObject()
                .put("systemId", sysId)
                .put("name", req.optString("name", sysId))
                .put("classification", req.optString("classification", "edge_node"))
                .put("origin", "android_native")
                .put("status", "connected")
                .put("health", "healthy")
                .put("endpointUri", req.optString("endpointUri", "http://127.0.0.1:7474"))
                .put("registeredAt", nowIso)
            registeredSystems[sysId] = rec
            recordAudit("register_discovered", "discovery", sysId, "allowed")
            persistToDisk()
            return 201 to JSONObject().put("system", rec)
        }

        if (method == "POST" && path == "/api/v1/udca/resources/register") {
            val req = parseJsonObject(requestBody)
            val resourceKey = req.optString("resourceKey", "").trim().ifBlank { "device:android" }
            val pol = resourceArbitrator.setPolicy(resourceKey, AndroidResourceArbitrator.AccessPolicy.SERIALIZED)
            return 201 to JSONObject().put("resourceKey", resourceKey).put("policy", pol.toJson())
        }

        if (method == "GET" && path == "/api/v1/udca/overview") {
            val peersArr = JSONArray()
            peerTrustStore.listPeers().forEach { peersArr.put(it.toJson()) }
            return 200 to JSONObject()
                .put("localNode", identity.buildSignedManifest(hw).optJSONObject("payload") ?: JSONObject())
                .put("peers", peersArr)
                .put("arbitration", resourceArbitrator.exportStateJson())
                .put("androidAdmin", deviceAdminProvider().toJson())
                .put("conformance", JSONObject().put("status", "android_native_active"))
        }

        if (method == "GET" && path == "/api/v1/connectors") {
            val connectors = JSONArray()
            for (iface in hw.advertisedUdcaInterfaces) {
                connectors.put(
                    JSONObject()
                        .put("connectorId", "conn.android.$iface")
                        .put("name", "Android Native $iface")
                        .put("category", iface)
                        .put("status", "connected")
                        .put("origin", "android_native")
                )
            }
            return 200 to JSONObject()
                .put("connectors", connectors)
                .put("categories", JSONArray(hw.advertisedUdcaInterfaces))
                .put("logs", JSONArray())
        }

        if (method == "GET" && path == "/api/v1/communication") {
            return 200 to JSONObject()
                .put("messages", JSONArray())
                .put("subscriptions", JSONArray())
                .put("stats", JSONObject().put("totalMessages", 0).put("controlPlaneMessages", 0).put("dataPlaneMessages", 0))
        }

        if (method == "GET" && path == "/api/v1/security") {
            return 200 to JSONObject()
                .put(
                    "summary",
                    JSONObject()
                        .put("registeredIdentities", registeredSystems.size + 1)
                        .put("activeGrants", registeredSystems.size + 1)
                        .put("pendingRequests", 0)
                        .put("revokedGrants", 0)
                        .put("deniedChecks", 0)
                )
                .put("identities", JSONArray())
                .put("requests", JSONArray())
                .put("grants", JSONArray())
                .put("audits", JSONArray(auditLog.take(30)))
        }

        if (method == "GET" && path == "/api/v1/orchestration") {
            return 200 to JSONObject().put("plans", JSONArray())
        }

        if (method == "GET" && path == "/api/v1/developer/docs") {
            return 200 to JSONObject()
                .put("usicVersion", "1.0.0")
                .put("runtime", "Android Standalone UDCA Node")
                .put("endpoints", JSONArray())
        }

        if (method == "GET" && path == "/api/v1/settings") {
            return 200 to JSONObject()
                .put("logLevel", "info")
                .put("storageBackend", "android_local_json")
                .put("operatingMode", "local_fallback")
                .put("localNodeId", identity.nodeId)
        }

        if (method == "GET" && path == "/api/v1/umade/overview") {
            val supportedAbis = android.os.Build.SUPPORTED_ABIS?.toList() ?: emptyList()
            val primaryAbi = supportedAbis.firstOrNull() ?: "arm64-v8a"
            val cpuArch = when {
                primaryAbi.startsWith("arm64") -> "arm64"
                primaryAbi.startsWith("armeabi") -> "arm32"
                primaryAbi == "x86_64" -> "x86_64"
                primaryAbi == "x86" -> "x86"
                else -> "unknown"
            }
            val abiNormalized = when (primaryAbi) {
                "x86_64" -> "android-x86_64"
                "x86" -> "android-x86"
                else -> primaryAbi
            }
            val hostProfile = JSONObject()
                .put("profileId", "android:${identity.nodeId}:$cpuArch:$abiNormalized")
                .put("detectedAt", nowIso)
                .put("hostname", modelLabel)
                .put("cpuArch", cpuArch)
                .put("endianness", "LE")
                .put("wordSizeBits", if (cpuArch == "arm32" || cpuArch == "x86") 32 else 64)
                .put("os", "android")
                .put("osName", "Android ${dev.optString("androidRelease", android.os.Build.VERSION.RELEASE)}")
                .put("osVersion", dev.optInt("sdkInt", android.os.Build.VERSION.SDK_INT).toString())
                .put("kernelVersion", System.getProperty("os.version") ?: "linux-android")
                .put("abi", abiNormalized)
                .put("callingConvention", "Android Bionic ($primaryAbi)")
                .put("libc", "bionic")
                .put(
                    "runtimeEnvironment",
                    JSONObject()
                        .put("runtime", "android-art")
                        .put("version", "API ${dev.optInt("sdkInt", android.os.Build.VERSION.SDK_INT)}")
                        .put("isContainerized", false)
                )
                .put("instructionSetCapabilities", JSONArray(supportedAbis))
                .put("nativeExecutionSupported", true)
                .put("availableDependencies", JSONArray(listOf("bionic", "android-api:${android.os.Build.VERSION.SDK_INT}")))
                .put("translationEngines", JSONArray())
                .put(
                    "restrictions",
                    JSONObject()
                        .put("isRootOrAdmin", false)
                        .put("privilegeElevationAllowed", false)
                        .put("autoPrivilegedInstallAllowed", false)
                        .put("notes", JSONArray(listOf("Android app sandbox; privilege elevation prohibited.")))
                )
                .put("hardwareValidation", "VERIFIED_ON_HOST")

            return 200 to JSONObject()
                .put("schemaVersion", "1.0.0")
                .put("hostProfile", hostProfile)
                .put("supportedTargetsMatrix", JSONArray())
                .put("publishers", JSONArray())
                .put("manifests", JSONArray())
                .put("binaries", JSONArray())
                .put("liveSelections", JSONArray())
                .put("deployments", JSONArray())
                .put("activeComponents", JSONArray())
                .put("rollbacks", JSONArray())
                .put("revocations", JSONArray())
                .put(
                    "summary",
                    JSONObject()
                        .put("supportedTargetsCount", supportedAbis.size)
                        .put("registeredManifests", 0)
                        .put("availableBinaries", 0)
                        .put("trustedPublishers", 0)
                        .put("revocationsCount", 0)
                        .put("deploymentsCount", 0)
                        .put("successfulDeployments", 0)
                        .put("availableTranslationEngines", 0)
                )
                .put("runtime", "android_standalone")
        }

        if (method == "GET" && (
                path == "/api/v1/secure-element/overview" ||
                path == "/api/v1/upf/overview" ||
                path == "/api/v1/discovery/udcr" ||
                path == "/api/v1/discovery/ecosystem" ||
                path == "/api/v1/saie/overview" ||
                path == "/api/v1/eac/overview" ||
                path == "/api/v1/udide/overview" ||
                path == "/api/v1/intelligence/overview" ||
                path == "/api/v1/intelligence/gil/overview"
            )
        ) {
            return 200 to JSONObject()
                .put("runtime", "android_standalone")
                .put("localNodeId", identity.nodeId)
                .put("status", "ready")
                .put("items", JSONArray())
                .put("readers", JSONArray())
                .put("protocols", JSONArray())
                .put("sessions", JSONArray())
                .put("commands", JSONArray())
                .put("entities", JSONArray())
                .put("predictions", JSONArray())
                .put("observations", JSONArray())
        }

        return null
    }

    private fun buildSystemsList(hw: AndroidHardwareReport): JSONArray {
        val arr = JSONArray()
        val dev = hw.rawJson.optJSONObject("device") ?: JSONObject()
        val modelLabel = "${dev.optString("manufacturer", "Android")} ${dev.optString("model", "Device")}".trim()
        val localPhoneId = "sys.android.${identity.nodeId.replace(":", "-")}"
        if (!registeredSystems.containsKey(localPhoneId)) {
            arr.put(
                JSONObject()
                    .put("systemId", localPhoneId)
                    .put("name", "$modelLabel (This Phone)")
                    .put("classification", "edge_node")
                    .put("origin", "android_native")
                    .put("status", "connected")
                    .put("health", "healthy")
                    .put("endpointUri", "http://127.0.0.1:7474")
                    .put("capabilities", JSONArray(hw.capabilityIds))
            )
        }
        registeredSystems.values.forEach { arr.put(it) }
        return arr
    }

    private fun buildCapabilitiesList(hw: AndroidHardwareReport): JSONArray {
        val arr = JSONArray()
        val localPhoneId = "sys.android.${identity.nodeId.replace(":", "-")}"
        for (capId in hw.capabilityIds) {
            arr.put(
                JSONObject()
                    .put("capabilityId", capId)
                    .put("systemId", localPhoneId)
                    .put("name", capId.removePrefix("cap.android.").replace('.', ' '))
                    .put("category", "mobile_hardware")
                    .put("verificationStatus", "VERIFIED")
                    .put("origin", "android_native")
            )
        }
        return arr
    }

    private fun recordAudit(action: String, category: String, target: String, outcome: String) {
        auditLog.add(
            0,
            JSONObject()
                .put("auditId", "aud_${UUID.randomUUID().toString().substring(0, 8)}")
                .put("action", action)
                .put("category", category)
                .put("actorId", "android-device-owner")
                .put("targetSystemId", target)
                .put("outcome", outcome)
                .put("timestamp", Instant.now().toString())
        )
        if (auditLog.size > 60) {
            auditLog.subList(60, auditLog.size).clear()
        }
    }

    private fun parseJsonObject(raw: String): JSONObject {
        return try {
            if (raw.isBlank()) JSONObject() else JSONObject(raw)
        } catch (_: Exception) {
            JSONObject()
        }
    }

    private fun hydrateFromDisk() {
        val file = storageFile ?: return
        if (!file.exists() || !file.isFile) return
        try {
            val root = JSONObject(file.readText(Charsets.UTF_8))
            root.optJSONArray("systems")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i) ?: continue
                    val id = obj.optString("systemId", "").trim()
                    if (id.isNotEmpty()) registeredSystems[id] = obj
                }
            }
            root.optJSONArray("discoveryHistory")?.let { arr ->
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.let { discoveryHistory.add(it) }
                }
            }
        } catch (_: Exception) {
            // Start fresh if file unreadable
        }
    }

    private fun persistToDisk() {
        val file = storageFile ?: return
        try {
            val sysArr = JSONArray()
            registeredSystems.values.forEach { sysArr.put(it) }
            val root = JSONObject()
                .put("systems", sysArr)
                .put("discoveryHistory", JSONArray(discoveryHistory.take(40)))
            AndroidPeerTrustStore.writeAtomically(file, root.toString(2), ownerOnly = true)
        } catch (_: Exception) {
            // Best-effort persistence
        }
    }
}
