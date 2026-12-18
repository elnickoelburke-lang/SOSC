package org.sosc.udca.agent

import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Hardened embedded UDCA v1.1 HTTP/1.1 Server running directly on the Android device.
 *
 * Security enforcement (fail-closed):
 *  - `POST /api/v1/udca/federation/sync-state` strictly verifies the incoming Ed25519 signature,
 *    SPKI fingerprint, canonical SHA-256, enrolled peer trust store membership, and anti-replay
 *    sequence/timestamp watermarks BEFORE allowing any remote lease to influence arbitration.
 *  - All mutating local control endpoints (`/api/v1/android/leases*`, `/api/v1/android/resources/policy`,
 *    `/api/v1/udca/peers/*`) require `Authorization: Bearer <localAgentToken>` checked in constant time.
 *  - Sensitive hardware & lease inspection endpoints require either loopback (local WebView) or
 *    valid operator Bearer authentication.
 */
class UdcaLocalNodeServer(
    private val port: Int,
    private val identity: NodeIdentityManager,
    private val hardwareInspector: HardwareCapabilityInspector,
    private val resourceArbitrator: AndroidResourceArbitrator,
    private val peerTrustStore: AndroidPeerTrustStore
) {
    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private val executor = Executors.newCachedThreadPool()

    fun start() {
        if (!running.compareAndSet(false, true)) return
        executor.execute {
            try {
                val ss = ServerSocket(port)
                serverSocket = ss
                while (running.get()) {
                    val client = ss.accept()
                    executor.execute { handleClient(client) }
                }
            } catch (_: Exception) {
                // Socket closed on shutdown
            }
        }
    }

    fun stop() {
        running.set(false)
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
    }

    fun dispatchRequest(
        method: String,
        path: String,
        authHeader: String?,
        isLoopback: Boolean,
        requestBody: String,
        hardwareOverride: AndroidHardwareReport? = null
    ): Pair<Int, JSONObject> {
        val hw = hardwareOverride ?: hardwareInspector.inspectLiveHardware()
        val isOperatorAuthed = peerTrustStore.verifyBearerToken(authHeader)
        val verifiedPeerIds = peerTrustStore.listPeerIdsJson()

        fun requireOperatorAuth(): Pair<Int, JSONObject>? {
            if (!isOperatorAuthed) {
                return 401 to JSONObject().put(
                    "error",
                    JSONObject()
                        .put("code", "UNAUTHORIZED")
                        .put("message", "Valid Authorization: Bearer <localAgentToken> is required.")
                )
            }
            return null
        }

        fun requireLoopbackOrOperatorAuth(): Pair<Int, JSONObject>? {
            if (!isLoopback && !isOperatorAuthed) {
                return 401 to JSONObject().put(
                    "error",
                    JSONObject()
                        .put("code", "UNAUTHORIZED")
                        .put("message", "Remote access to Android hardware or lease state requires operator authentication.")
                )
            }
            return null
        }

        return when {
            method == "GET" && path == "/api/health" -> 200 to JSONObject()
                .put("status", "ok")
                .put("specification", "UDCA v1.1 Android Native Agent")
                .put("nodeId", identity.nodeId)
                .put("enrolledPeerCount", peerTrustStore.listPeers().size)

            method == "GET" && path == "/api/v1/udca/node-manifest" ->
                200 to identity.buildSignedManifest(hw)

            method == "GET" && path == "/api/v1/udca/state" ->
                200 to identity.buildSignedStateSnapshot(
                    hw,
                    resourceArbitrator.getActiveLeasesJson(),
                    resourceArbitrator.getContendedResourcesJson(),
                    verifiedPeerIds
                )

            method == "GET" && path == "/api/v1/android/hardware" -> {
                requireLoopbackOrOperatorAuth()?.let { return it }
                200 to hw.rawJson
            }

            method == "GET" && path == "/api/v1/android/leases" -> {
                requireLoopbackOrOperatorAuth()?.let { return it }
                200 to resourceArbitrator.exportStateJson()
            }

            method == "GET" && path == "/api/v1/udca/peers" -> {
                requireLoopbackOrOperatorAuth()?.let { return it }
                val arr = JSONArray()
                peerTrustStore.listPeers().forEach { arr.put(it.toJson()) }
                200 to JSONObject().put("peers", arr)
            }

            method == "POST" && path == "/api/v1/udca/peers/enroll" -> {
                requireOperatorAuth()?.let { return it }
                try {
                    val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                    val manifest = req.optJSONObject("manifest") ?: req
                    val enrolled = peerTrustStore.enrollVerifiedPeer(manifest, identity.nodeId)
                    201 to enrolled.toJson()
                } catch (e: SecurityException) {
                    403 to JSONObject().put(
                        "error",
                        JSONObject().put("code", "INVALID_MANIFEST_SIGNATURE").put("message", e.message)
                    )
                } catch (e: Exception) {
                    400 to JSONObject().put(
                        "error",
                        JSONObject().put("code", "PEER_ENROLL_ERROR").put("message", e.message ?: "Invalid request")
                    )
                }
            }

            method == "POST" && path == "/api/v1/udca/peers/remove" -> {
                requireOperatorAuth()?.let { return it }
                try {
                    val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                    val nodeId = req.optString("nodeId", "").trim()
                    if (nodeId.isEmpty()) {
                        400 to JSONObject().put("error", "nodeId is required")
                    } else {
                        val removed = peerTrustStore.removePeer(nodeId)
                        if (removed) 200 to JSONObject().put("removed", true).put("nodeId", nodeId)
                        else 404 to JSONObject().put("error", "Peer not found")
                    }
                } catch (e: Exception) {
                    400 to JSONObject().put("error", e.message ?: "Invalid JSON")
                }
            }

            method == "POST" && path == "/api/v1/android/leases" -> {
                requireOperatorAuth()?.let { return it }
                try {
                    val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                    val resourceKey = req.optString("resourceKey", "").trim()
                    val holder = req.optString("holderSubsystem", identity.nodeId).trim()
                    if (resourceKey.isEmpty()) {
                        400 to JSONObject().put("error", "resourceKey is required")
                    } else {
                        val decision = resourceArbitrator.requestLease(
                            resourceKey = resourceKey,
                            holderSubsystem = holder,
                            priority = req.optInt("priority", 50),
                            ttlSeconds = req.optInt("ttlSeconds", 30),
                            purpose = req.optString("purpose", "hardware_access"),
                            queueIfBusy = if (req.has("queueIfBusy")) req.optBoolean("queueIfBusy") else null,
                            waitTimeoutSeconds = if (req.has("waitTimeoutSeconds")) req.optInt("waitTimeoutSeconds") else null,
                            holderNodeId = identity.nodeId
                        )
                        val code = when (decision.outcome) {
                            "granted" -> 201
                            "queued" -> 202
                            else -> 409
                        }
                        code to decision.toJson()
                    }
                } catch (e: Exception) {
                    400 to JSONObject().put("error", e.message ?: "Invalid JSON")
                }
            }

            method == "POST" && path == "/api/v1/android/leases/release" -> {
                requireOperatorAuth()?.let { return it }
                try {
                    val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                    val leaseId = req.optString("leaseId", "").trim()
                    val actor = req.optString("actorSubsystem", "").ifBlank { null }
                    val forceAdmin = req.optBoolean("forceAdmin", false)
                    val res = resourceArbitrator.releaseLeaseAuthorized(
                        leaseId = leaseId,
                        actorSubsystem = actor,
                        isOperatorAdmin = forceAdmin || actor == null
                    )
                    if (!res.allowed) {
                        val code = when (res.errorCode) {
                            "LEASE_NOT_FOUND" -> 404
                            "UNAUTHORIZED_LEASE_RELEASE" -> 403
                            else -> 409
                        }
                        code to JSONObject().put(
                            "error",
                            JSONObject().put("code", res.errorCode).put("message", res.message)
                        )
                    } else {
                        val resp = JSONObject().put("released", res.lease!!.toJson())
                        if (res.promotedLease != null) resp.put("promotedLease", res.promotedLease.toJson())
                        200 to resp
                    }
                } catch (e: Exception) {
                    400 to JSONObject().put("error", e.message ?: "Invalid JSON")
                }
            }

            method == "POST" && path == "/api/v1/android/leases/renew" -> {
                requireOperatorAuth()?.let { return it }
                try {
                    val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                    val leaseId = req.optString("leaseId", "").trim()
                    val actor = req.optString("actorSubsystem", "").ifBlank { null }
                    val ttl = req.optInt("ttlSeconds", 30)
                    val res = resourceArbitrator.renewLeaseAuthorized(
                        leaseId = leaseId,
                        actorSubsystem = actor,
                        ttlSeconds = ttl,
                        isOperatorAdmin = actor == null
                    )
                    if (!res.allowed) {
                        val code = when (res.errorCode) {
                            "LEASE_NOT_FOUND" -> 404
                            "UNAUTHORIZED_LEASE_RENEWAL" -> 403
                            else -> 409
                        }
                        code to JSONObject().put(
                            "error",
                            JSONObject().put("code", res.errorCode).put("message", res.message)
                        )
                    } else {
                        200 to JSONObject().put("renewed", res.lease!!.toJson())
                    }
                } catch (e: Exception) {
                    400 to JSONObject().put("error", e.message ?: "Invalid JSON")
                }
            }

            method == "POST" && path == "/api/v1/android/leases/fence-ack" -> {
                requireOperatorAuth()?.let { return it }
                try {
                    val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                    val resourceKey = req.optString("resourceKey", "").trim()
                    val leaseId = req.optString("leaseId", "").ifBlank { null }
                    if (resourceKey.isEmpty()) {
                        400 to JSONObject().put("error", "resourceKey is required")
                    } else {
                        val cleared = resourceArbitrator.acknowledgeHardwareFence(resourceKey, leaseId)
                        if (cleared) 200 to JSONObject().put("acknowledged", true).put("resourceKey", resourceKey)
                        else 404 to JSONObject().put("error", "No matching fenced resource found")
                    }
                } catch (e: Exception) {
                    400 to JSONObject().put("error", e.message ?: "Invalid JSON")
                }
            }

            method == "POST" && path == "/api/v1/android/resources/policy" -> {
                requireOperatorAuth()?.let { return it }
                try {
                    val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                    val resourceKey = req.optString("resourceKey", "").trim()
                    if (resourceKey.isEmpty()) {
                        400 to JSONObject().put("error", "resourceKey is required")
                    } else {
                        val pol = resourceArbitrator.setPolicy(
                            resourceKey = resourceKey,
                            policy = AndroidResourceArbitrator.AccessPolicy.fromWire(req.optString("policy")),
                            maxSharedHolders = req.optInt("maxSharedHolders", 4),
                            defaultWaitTimeoutSeconds = req.optInt("defaultWaitTimeoutSeconds", 30)
                        )
                        200 to pol.toJson()
                    }
                } catch (e: Exception) {
                    400 to JSONObject().put("error", e.message ?: "Invalid JSON")
                }
            }

            method == "POST" && path == "/api/v1/udca/federation/sync-state" -> {
                // FAIL CLOSED: strictly authenticate enrolled peer & Ed25519 signature + anti-replay BEFORE arbitration
                val reqObj = try {
                    if (requestBody.isBlank()) null else JSONObject(requestBody)
                } catch (_: Exception) {
                    null
                }
                val snapshot = reqObj?.optJSONObject("snapshot")
                val authCheck = peerTrustStore.verifyEnrolledPeerStateSnapshot(snapshot, identity.nodeId)
                if (!authCheck.accepted || authCheck.peerNodeId == null || snapshot == null) {
                    403 to JSONObject().put(
                        "error",
                        JSONObject()
                            .put("code", authCheck.errorCode ?: "UDCA_STATE_SYNC_REJECTED")
                            .put("message", authCheck.errorMessage ?: "Peer state snapshot failed authentication.")
                    )
                } else {
                    val payload = snapshot.getJSONObject("payload")
                    val remoteLeases = payload.optJSONArray("activeLeases") ?: JSONArray()
                    val outcome = resourceArbitrator.reconcileRemoteLeasesDetailed(
                        localNodeId = identity.nodeId,
                        remoteNodeId = authCheck.peerNodeId,
                        remoteActiveLeases = remoteLeases
                    )
                    val updatedLeases = resourceArbitrator.getActiveLeasesJson()
                    val updatedContended = resourceArbitrator.getContendedResourcesJson()
                    200 to JSONObject()
                        .put("accepted", true)
                        .put("verifiedPeerNodeId", authCheck.peerNodeId)
                        .put("peerNodeId", identity.nodeId)
                        .put("localLeasesYielded", JSONArray(outcome.yieldedLeaseIds))
                        .put("splitBrainResources", JSONArray(outcome.splitBrainResources))
                        .put(
                            "peerStateSnapshot",
                            identity.buildSignedStateSnapshot(hw, updatedLeases, updatedContended, verifiedPeerIds)
                        )
                }
            }

            else -> 404 to JSONObject()
                .put("error", JSONObject().put("code", "NOT_FOUND").put("message", "Unknown path: $path"))
        }
    }

    private fun handleClient(socket: Socket) {
        socket.use { client ->
            client.soTimeout = 5000
            val reader = BufferedReader(InputStreamReader(client.getInputStream(), Charsets.UTF_8))
            val requestLine = reader.readLine() ?: return
            val parts = requestLine.split(" ")
            if (parts.size < 2) return
            val method = parts[0].uppercase()
            val path = parts[1].substringBefore("?")

            var contentLength = 0
            var authHeader: String? = null
            while (true) {
                val line = reader.readLine() ?: break
                if (line.isEmpty()) break
                val lower = line.lowercase()
                if (lower.startsWith("content-length:")) {
                    contentLength = line.substringAfter(":").trim().toIntOrNull() ?: 0
                } else if (lower.startsWith("authorization:")) {
                    authHeader = line.substringAfter(":").trim()
                }
            }
            var requestBody = ""
            if (contentLength > 0 && contentLength <= 262144) {
                val buf = CharArray(contentLength)
                var readTotal = 0
                while (readTotal < contentLength) {
                    val n = reader.read(buf, readTotal, contentLength - readTotal)
                    if (n <= 0) break
                    readTotal += n
                }
                requestBody = String(buf, 0, readTotal)
            }

            val isLoopback = client.inetAddress?.isLoopbackAddress == true
            val (statusCode, bodyJson) = dispatchRequest(method, path, authHeader, isLoopback, requestBody)

            val bodyBytes = bodyJson.toString().toByteArray(Charsets.UTF_8)
            val statusText = when (statusCode) {
                200 -> "OK"
                201 -> "Created"
                202 -> "Accepted"
                400 -> "Bad Request"
                401 -> "Unauthorized"
                403 -> "Forbidden"
                409 -> "Conflict"
                else -> "Not Found"
            }
            val header = buildString {
                append("HTTP/1.1 $statusCode $statusText\r\n")
                append("Content-Type: application/json; charset=utf-8\r\n")
                append("Content-Length: ${bodyBytes.size}\r\n")
                append("Connection: close\r\n\r\n")
            }
            val out = client.getOutputStream()
            out.write(header.toByteArray(Charsets.UTF_8))
            out.write(bodyBytes)
            out.flush()
        }
    }
}
