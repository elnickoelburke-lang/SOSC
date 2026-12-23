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
 *    SPKI fingerprint, canonical SHA-256, enrolled peer trust store membership, and strict anti-replay
 *    sequence/timestamp watermarks BEFORE allowing any remote lease to influence arbitration.
 *  - All mutating local control endpoints (`/api/v1/android/leases`, `/api/v1/android/resources/policy`,
 *    `/api/v1/udca/peers/enroll`, `/api/v1/udca/peers/remove`) require `Authorization: Bearer <localAgentToken>` checked in constant time.
 *  - Lease release/renew endpoints never auto-escalate privileges when `actorSubsystem` is omitted;
 *    an explicit `actorSubsystem` matching the lease holder (or explicit `operatorOverride: true`
 *    under valid Bearer authentication) is required.
 *  - Hardware fence acknowledgement requires explicit `physicalHandleReleased: true` AND the exact
 *    fenced `leaseId`.
 *  - Sensitive hardware & lease inspection endpoints require either loopback (local WebView) or
 *    valid operator Bearer authentication.
 */
class UdcaLocalNodeServer(
    private val port: Int,
    private val identity: NodeIdentityManager,
    private val hardwareProvider: () -> AndroidHardwareReport,
    private val resourceArbitrator: AndroidResourceArbitrator,
    private val peerTrustStore: AndroidPeerTrustStore,
    private val deviceAdminProvider: (() -> AndroidAdminInspectionReport)? = null,
    private val secureElementProvider: (() -> JSONObject)? = null,
    private val consoleBackend: AndroidAppConsoleBackend? = null,
    private val staticAssetProvider: ((String) -> Pair<String, ByteArray>?)? = null
) {
    constructor(
        port: Int,
        identity: NodeIdentityManager,
        hardwareInspector: HardwareCapabilityInspector,
        resourceArbitrator: AndroidResourceArbitrator,
        peerTrustStore: AndroidPeerTrustStore
    ) : this(
        port = port,
        identity = identity,
        hardwareProvider = { hardwareInspector.inspectLiveHardware() },
        resourceArbitrator = resourceArbitrator,
        peerTrustStore = peerTrustStore
    )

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

    private fun unauthorizedError(message: String): Pair<Int, JSONObject> {
        return 401 to JSONObject().put(
            "error",
            JSONObject()
                .put("code", "UNAUTHORIZED")
                .put("message", message)
        )
    }

    private fun errorResponse(status: Int, code: String, message: String): Pair<Int, JSONObject> {
        return status to JSONObject().put(
            "error",
            JSONObject()
                .put("code", code)
                .put("message", message)
        )
    }

    fun dispatchRequest(
        method: String,
        path: String,
        authHeader: String?,
        isLoopback: Boolean,
        requestBody: String,
        hardwareOverride: AndroidHardwareReport? = null
    ): Pair<Int, JSONObject> {
        val hw = hardwareOverride ?: hardwareProvider()
        val isOperatorAuthed = peerTrustStore.verifyBearerToken(authHeader)
        val verifiedPeerIds = peerTrustStore.listPeerIdsJson()

        if (method == "GET" && path == "/api/health") {
            return 200 to JSONObject()
                .put("status", "ok")
                .put("specification", "UDCA v1.1 Android Native Agent")
                .put("nodeId", identity.nodeId)
                .put("enrolledPeerCount", peerTrustStore.listPeers().size)
        }

        if (method == "GET" && path == "/api/v1/udca/node-manifest") {
            return 200 to identity.buildSignedManifest(hw)
        }

        if (method == "GET" && path == "/api/v1/udca/state") {
            return 200 to identity.buildSignedStateSnapshot(
                hw,
                resourceArbitrator.getActiveLeasesJson(),
                resourceArbitrator.getContendedResourcesJson(),
                verifiedPeerIds
            )
        }

        if (method == "GET" && path == "/api/v1/android/hardware") {
            if (!isLoopback && !isOperatorAuthed) {
                return unauthorizedError("Remote access to Android hardware telemetry requires operator authentication.")
            }
            return 200 to hw.rawJson
        }

        if (method == "GET" && path == "/api/v1/android/admin-status") {
            if (!isLoopback && !isOperatorAuthed) {
                return unauthorizedError("Remote access to Android Device Owner / Profile Owner status requires operator authentication.")
            }
            val report = deviceAdminProvider?.invoke()?.toJson() ?: JSONObject()
                .put("deviceOwnerVerified", false)
                .put("profileOwnerVerified", false)
                .put("orgOwnedWorkProfileVerified", false)
                .put("ownershipScope", "unverified")
                .put("notes", "DeviceAdminInspector not attached in this runtime.")
            return 200 to report
        }

        if (method == "GET" && path == "/api/v1/android/secure-element/discover") {
            if (!isLoopback && !isOperatorAuthed) {
                return unauthorizedError("Remote access to OMAPI secure-element reader discovery requires operator authentication.")
            }
            val report = secureElementProvider?.invoke() ?: JSONObject()
                .put("omapiAvailable", false)
                .put("readers", JSONArray())
                .put("notes", "OMAPI SecureElementDiscovery not attached in this runtime.")
            return 200 to report
        }

        if (method == "GET" && path == "/api/v1/android/leases") {
            if (!isLoopback && !isOperatorAuthed) {
                return unauthorizedError("Remote access to Android arbitration leases requires operator authentication.")
            }
            return 200 to resourceArbitrator.exportStateJson()
        }

        if (method == "GET" && path == "/api/v1/udca/peers") {
            if (!isLoopback && !isOperatorAuthed) {
                return unauthorizedError("Remote access to enrolled peer trust store requires operator authentication.")
            }
            val arr = JSONArray()
            peerTrustStore.listPeers().forEach { arr.put(it.toJson()) }
            return 200 to JSONObject().put("peers", arr)
        }

        if (method == "POST" && path == "/api/v1/udca/peers/enroll") {
            if (!isOperatorAuthed) {
                return unauthorizedError("Valid Authorization: Bearer <localAgentToken> is required.")
            }
            return try {
                val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                val manifest = req.optJSONObject("manifest") ?: req
                val enrolled = peerTrustStore.enrollVerifiedPeer(manifest, identity.nodeId)
                201 to enrolled.toJson()
            } catch (e: SecurityException) {
                errorResponse(403, "INVALID_MANIFEST_SIGNATURE", e.message ?: "Manifest verification failed.")
            } catch (e: Exception) {
                errorResponse(400, "PEER_ENROLL_ERROR", e.message ?: "Invalid request.")
            }
        }

        if (method == "POST" && path == "/api/v1/udca/peers/remove") {
            if (!isOperatorAuthed) {
                return unauthorizedError("Valid Authorization: Bearer <localAgentToken> is required.")
            }
            return try {
                val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                val nodeId = req.optString("nodeId", "").trim()
                if (nodeId.isEmpty()) {
                    errorResponse(400, "INVALID_REQUEST", "nodeId is required.")
                } else {
                    val removed = peerTrustStore.removePeer(nodeId)
                    if (removed) {
                        200 to JSONObject().put("removed", true).put("nodeId", nodeId)
                    } else {
                        errorResponse(404, "PEER_NOT_FOUND", "Peer not found.")
                    }
                }
            } catch (e: Exception) {
                errorResponse(400, "INVALID_JSON", e.message ?: "Invalid JSON.")
            }
        }

        if (method == "POST" && path == "/api/v1/android/leases") {
            if (!isOperatorAuthed) {
                return unauthorizedError("Valid Authorization: Bearer <localAgentToken> is required.")
            }
            return try {
                val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                val resourceKey = req.optString("resourceKey", "").trim()
                val holder = req.optString("holderSubsystem", "").trim()
                if (resourceKey.isEmpty() || holder.isEmpty()) {
                    errorResponse(400, "INVALID_REQUEST", "resourceKey and holderSubsystem are required.")
                } else {
                    val decision = resourceArbitrator.requestLease(
                        resourceKey = resourceKey,
                        holderSubsystem = holder,
                        priority = req.optInt("priority", 50),
                        ttlSeconds = req.optInt("ttlSeconds", 30),
                        purpose = req.optString("purpose", "hardware_access"),
                        queueIfBusy = if (req.has("queueIfBusy")) req.optBoolean("queueIfBusy") else null,
                        waitTimeoutSeconds = if (req.has("waitTimeoutSeconds")) req.optInt("waitTimeoutSeconds") else null,
                        holderNodeId = identity.nodeId,
                        allowPreemption = req.optBoolean("allowPreemption", false)
                    )
                    val code = when (decision.outcome) {
                        "granted" -> 201
                        "queued" -> 202
                        else -> 409
                    }
                    code to decision.toJson()
                }
            } catch (e: Exception) {
                errorResponse(400, "INVALID_JSON", e.message ?: "Invalid JSON.")
            }
        }

        if (method == "POST" && path == "/api/v1/android/leases/release") {
            if (!isOperatorAuthed) {
                return unauthorizedError("Valid Authorization: Bearer <localAgentToken> is required.")
            }
            return try {
                val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                val leaseId = req.optString("leaseId", "").trim()
                val actor = req.optString("actorSubsystem", "").trim().ifBlank { null }
                val operatorOverride = req.optBoolean("operatorOverride", false)
                if (leaseId.isEmpty()) {
                    errorResponse(400, "INVALID_REQUEST", "leaseId is required.")
                } else if (actor == null && !operatorOverride) {
                    errorResponse(
                        400,
                        "ACTOR_REQUIRED",
                        "actorSubsystem is required unless operatorOverride=true is explicitly specified."
                    )
                } else {
                    val res = resourceArbitrator.releaseLeaseAuthorized(
                        leaseId = leaseId,
                        actorSubsystem = actor,
                        isOperatorAdmin = operatorOverride
                    )
                    if (!res.allowed) {
                        val code = when (res.errorCode) {
                            "LEASE_NOT_FOUND" -> 404
                            "UNAUTHORIZED_LEASE_RELEASE" -> 403
                            else -> 409
                        }
                        errorResponse(code, res.errorCode ?: "LEASE_RELEASE_FAILED", res.message)
                    } else {
                        val resp = JSONObject().put("released", res.lease!!.toJson())
                        val promoted = res.promotedLease
                        if (promoted != null) {
                            resp.put("promotedLease", promoted.toJson())
                        }
                        200 to resp
                    }
                }
            } catch (e: Exception) {
                errorResponse(400, "INVALID_JSON", e.message ?: "Invalid JSON.")
            }
        }

        if (method == "POST" && path == "/api/v1/android/leases/renew") {
            if (!isOperatorAuthed) {
                return unauthorizedError("Valid Authorization: Bearer <localAgentToken> is required.")
            }
            return try {
                val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                val leaseId = req.optString("leaseId", "").trim()
                val actor = req.optString("actorSubsystem", "").trim().ifBlank { null }
                val operatorOverride = req.optBoolean("operatorOverride", false)
                val ttl = req.optInt("ttlSeconds", 30)
                if (leaseId.isEmpty()) {
                    errorResponse(400, "INVALID_REQUEST", "leaseId is required.")
                } else if (actor == null && !operatorOverride) {
                    errorResponse(
                        400,
                        "ACTOR_REQUIRED",
                        "actorSubsystem is required unless operatorOverride=true is explicitly specified."
                    )
                } else {
                    val res = resourceArbitrator.renewLeaseAuthorized(
                        leaseId = leaseId,
                        actorSubsystem = actor,
                        ttlSeconds = ttl,
                        isOperatorAdmin = operatorOverride
                    )
                    if (!res.allowed) {
                        val code = when (res.errorCode) {
                            "LEASE_NOT_FOUND" -> 404
                            "UNAUTHORIZED_LEASE_RENEWAL" -> 403
                            else -> 409
                        }
                        errorResponse(code, res.errorCode ?: "LEASE_RENEW_FAILED", res.message)
                    } else {
                        200 to JSONObject().put("renewed", res.lease!!.toJson())
                    }
                }
            } catch (e: Exception) {
                errorResponse(400, "INVALID_JSON", e.message ?: "Invalid JSON.")
            }
        }

        if (method == "POST" && path == "/api/v1/android/leases/fence-ack") {
            if (!isOperatorAuthed) {
                return unauthorizedError("Valid Authorization: Bearer <localAgentToken> is required.")
            }
            return try {
                val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                val resourceKey = req.optString("resourceKey", "").trim()
                val leaseId = req.optString("leaseId", "").trim()
                val physicalHandleReleased = req.optBoolean("physicalHandleReleased", false)
                if (resourceKey.isEmpty() || leaseId.isEmpty()) {
                    errorResponse(400, "INVALID_REQUEST", "resourceKey and leaseId are required.")
                } else if (!physicalHandleReleased) {
                    errorResponse(
                        400,
                        "HARDWARE_RELEASE_CONFIRMATION_REQUIRED",
                        "physicalHandleReleased=true must be explicitly asserted after closing the underlying hardware handle."
                    )
                } else {
                    val cleared = resourceArbitrator.acknowledgeHardwareFence(
                        resourceKey = resourceKey,
                        leaseId = leaseId,
                        physicalHandleReleased = true
                    )
                    if (cleared) {
                        200 to JSONObject()
                            .put("acknowledged", true)
                            .put("resourceKey", resourceKey)
                            .put("leaseId", leaseId)
                    } else {
                        errorResponse(404, "FENCED_RESOURCE_NOT_FOUND", "No matching fenced resource/lease found.")
                    }
                }
            } catch (e: Exception) {
                errorResponse(400, "INVALID_JSON", e.message ?: "Invalid JSON.")
            }
        }

        if (method == "POST" && path == "/api/v1/android/leases/handoff") {
            if (!isOperatorAuthed) {
                return unauthorizedError("Valid Authorization: Bearer <localAgentToken> is required.")
            }
            return try {
                val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                val handoffId = req.optString("handoffId", "").trim()
                if (handoffId.isNotEmpty()) {
                    val drainConfirmed = req.optBoolean("drainConfirmed", false)
                    val (hoff, newLease) = resourceArbitrator.completeHandoff(handoffId, drainConfirmed)
                    if (hoff == null) {
                        errorResponse(404, "HANDOFF_NOT_FOUND", "Handoff not found.")
                    } else {
                        val out = JSONObject().put("handoff", hoff.toJson())
                        if (newLease != null) out.put("newLease", newLease.toJson())
                        200 to out
                    }
                } else {
                    val leaseId = req.optString("leaseId", "").trim()
                    val toSubsystem = req.optString("toSubsystem", "").trim()
                    if (leaseId.isEmpty() || toSubsystem.isEmpty()) {
                        errorResponse(400, "INVALID_REQUEST", "leaseId and toSubsystem are required.")
                    } else {
                        val hoff = resourceArbitrator.initiateHandoff(
                            leaseId = leaseId,
                            toSubsystem = toSubsystem,
                            toNodeId = req.optString("toNodeId", identity.nodeId),
                            reason = req.optString("reason", "Cooperative handoff")
                        )
                        if (hoff == null) {
                            errorResponse(404, "LEASE_NOT_ACTIVE", "Active lease not found.")
                        } else {
                            201 to hoff.toJson()
                        }
                    }
                }
            } catch (e: Exception) {
                errorResponse(400, "INVALID_JSON", e.message ?: "Invalid JSON.")
            }
        }

        if (method == "POST" && path == "/api/v1/android/resources/policy") {
            if (!isOperatorAuthed) {
                return unauthorizedError("Valid Authorization: Bearer <localAgentToken> is required.")
            }
            return try {
                val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                val resourceKey = req.optString("resourceKey", "").trim()
                if (resourceKey.isEmpty()) {
                    errorResponse(400, "INVALID_REQUEST", "resourceKey is required.")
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
                errorResponse(400, "INVALID_JSON", e.message ?: "Invalid JSON.")
            }
        }

        if (method == "POST" && path == "/api/v1/udca/federation/sync-state") {
            // FAIL CLOSED: strictly authenticate enrolled peer & Ed25519 signature + strict anti-replay BEFORE arbitration
            val reqObj = try {
                if (requestBody.isBlank()) null else JSONObject(requestBody)
            } catch (_: Exception) {
                null
            }
            val snapshot = reqObj?.optJSONObject("snapshot")
            val authCheck = peerTrustStore.verifyEnrolledPeerStateSnapshot(snapshot, identity.nodeId)
            val verifiedPeerId = authCheck.peerNodeId
            if (!authCheck.accepted || verifiedPeerId == null || snapshot == null) {
                return errorResponse(
                    403,
                    authCheck.errorCode ?: "UDCA_STATE_SYNC_REJECTED",
                    authCheck.errorMessage ?: "Peer state snapshot failed authentication."
                )
            }

            val payload = snapshot.getJSONObject("payload")
            val remoteLeases = payload.optJSONArray("activeLeases") ?: JSONArray()
            val outcome = resourceArbitrator.reconcileRemoteLeasesDetailed(
                localNodeId = identity.nodeId,
                remoteNodeId = verifiedPeerId,
                remoteActiveLeases = remoteLeases
            )
            val updatedLeases = resourceArbitrator.getActiveLeasesJson()
            val updatedContended = resourceArbitrator.getContendedResourcesJson()
            return 200 to JSONObject()
                .put("accepted", true)
                .put("verifiedPeerNodeId", verifiedPeerId)
                .put("peerNodeId", identity.nodeId)
                .put("localLeasesYielded", JSONArray(outcome.yieldedLeaseIds))
                .put("splitBrainResources", JSONArray(outcome.splitBrainResources))
                .put(
                    "peerStateSnapshot",
                    identity.buildSignedStateSnapshot(hw, updatedLeases, updatedContended, verifiedPeerIds)
                )
        }

        if (method == "GET" && path == "/api/v1/sdim/overview") {
            if (!isLoopback && !isOperatorAuthed) {
                return unauthorizedError("Remote access to SDIM overview requires operator authentication.")
            }
            return 200 to identity.buildSdimSummaryJson()
        }

        if (method == "POST" && path == "/api/v1/sdim/auth/challenge") {
            return try {
                val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                val target = req.optString("expectedResponderNodeId", "").trim().ifBlank { null }
                val ttl = req.optInt("ttlSeconds", 60)
                201 to identity.issueChallenge(target, ttl)
            } catch (e: Exception) {
                errorResponse(400, "SDIM_CHALLENGE_ERROR", e.message ?: "Invalid challenge request.")
            }
        }

        if (method == "POST" && path == "/api/v1/sdim/auth/verify") {
            return try {
                val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                val response = req.optJSONObject("response") ?: req
                val payload = response.optJSONObject("payload")
                val responderNodeId = payload?.optString("responderNodeId", "")?.trim().orEmpty()
                if (responderNodeId.isEmpty()) {
                    return errorResponse(400, "INVALID_RESPONSE", "response.payload.responderNodeId is required.")
                }
                val pinnedKey: String
                val expectedVer: Int
                if (responderNodeId == identity.nodeId) {
                    pinnedKey = identity.publicKeyPem
                    expectedVer = identity.keyVersion
                } else {
                    val peer = peerTrustStore.getPeer(responderNodeId)
                        ?: return errorResponse(403, "PEER_NOT_ENROLLED", "Peer \"$responderNodeId\" is not enrolled.")
                    if (peer.revoked) {
                        return errorResponse(403, "PEER_REVOKED", "Peer \"$responderNodeId\" is revoked.")
                    }
                    pinnedKey = peer.publicKeyPem
                    expectedVer = peer.keyVersion
                }
                val verify = identity.verifyChallengeResponse(response, pinnedKey, expectedVer)
                if (!verify.valid) {
                    errorResponse(403, "SDIM_CHALLENGE_REJECTED", verify.reason ?: "Challenge verification failed.")
                } else {
                    if (responderNodeId != identity.nodeId) {
                        peerTrustStore.recordPeerChallengeLiveness(
                            responderNodeId,
                            payload?.optString("assuranceTier", ""),
                            payload?.optBoolean("hardwareBacked", false) ?: false
                        )
                    }
                    200 to JSONObject()
                        .put("verified", true)
                        .put("responderNodeId", responderNodeId)
                }
            } catch (e: Exception) {
                errorResponse(400, "SDIM_VERIFY_ERROR", e.message ?: "Invalid challenge response.")
            }
        }

        if (method == "POST" && path == "/api/v1/sdim/keys/rotate") {
            if (!isOperatorAuthed) {
                return unauthorizedError("Valid Authorization: Bearer <localAgentToken> is required.")
            }
            return try {
                val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                val reason = req.optString("reason", "Operator-initiated Android SDIM key rotation")
                val grace = req.optInt("graceWindowSeconds", 300)
                201 to identity.rotateOperationalKey(reason, grace)
            } catch (e: Exception) {
                errorResponse(400, "SDIM_ROTATE_ERROR", e.message ?: "Key rotation failed.")
            }
        }

        if (method == "POST" && path == "/api/v1/sdim/peers/rotate") {
            return try {
                val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                val record = req.optJSONObject("rotationRecord") ?: req
                val updated = peerTrustStore.applyPeerKeyRotation(record)
                200 to JSONObject().put("accepted", true).put("peer", updated.toJson())
            } catch (e: SecurityException) {
                errorResponse(403, "SDIM_ROTATION_REJECTED", e.message ?: "Peer key rotation rejected.")
            } catch (e: Exception) {
                errorResponse(400, "SDIM_PEER_ROTATE_ERROR", e.message ?: "Invalid rotation record.")
            }
        }

        if (method == "POST" && path == "/api/v1/sdim/peers/revoke") {
            if (!isOperatorAuthed) {
                return unauthorizedError("Valid Authorization: Bearer <localAgentToken> is required.")
            }
            return try {
                val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                val nodeId = req.optString("nodeId", "").trim()
                val reason = req.optString("reason", "Operator SDIM revocation")
                if (nodeId.isEmpty()) {
                    errorResponse(400, "INVALID_REQUEST", "nodeId is required.")
                } else {
                    val revoked = peerTrustStore.revokePeer(nodeId, reason)
                        ?: return errorResponse(404, "PEER_NOT_FOUND", "Peer \"$nodeId\" not found.")
                    200 to JSONObject().put("revoked", true).put("peer", revoked.toJson())
                }
            } catch (e: Exception) {
                errorResponse(400, "SDIM_REVOKE_ERROR", e.message ?: "Revocation failed.")
            }
        }

        if ((isLoopback || isOperatorAuthed) && consoleBackend != null && path.startsWith("/api/v1/")) {
            val handled = consoleBackend.handleApiRequest(method, path, requestBody, hw)
            if (handled != null) return handled
        }

        return errorResponse(404, "NOT_FOUND", "Unknown path: $path")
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

            // Serve bundled standalone SoSC web UI for non-API GET requests on loopback
            if (method == "GET" && isLoopback && !path.startsWith("/api/") && staticAssetProvider != null) {
                val asset = staticAssetProvider.invoke(path) ?: staticAssetProvider.invoke("/index.html")
                if (asset != null) {
                    val (contentType, assetBytes) = asset
                    val header = buildString {
                        append("HTTP/1.1 200 OK\r\n")
                        append("Content-Type: $contentType\r\n")
                        append("Content-Length: ${assetBytes.size}\r\n")
                        append("Cache-Control: no-cache\r\n")
                        append("Connection: close\r\n\r\n")
                    }
                    val out = client.getOutputStream()
                    out.write(header.toByteArray(Charsets.UTF_8))
                    out.write(assetBytes)
                    out.flush()
                    return
                }
            }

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
