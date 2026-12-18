package org.sosc.udca.agent

import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Lightweight embedded UDCA v1.1 HTTP/1.1 Server running directly on the Android device.
 * Publishes live Ed25519-signed node manifest, signed node state snapshot, and hardware inventory
 * so other Android devices or the central SoSC Console can probe and federate over LAN Wi-Fi.
 */
class UdcaLocalNodeServer(
    private val port: Int,
    private val identity: NodeIdentityManager,
    private val hardwareInspector: HardwareCapabilityInspector,
    private val resourceArbitrator: AndroidResourceArbitrator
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
            while (true) {
                val line = reader.readLine() ?: break
                if (line.isEmpty()) break
                if (line.lowercase().startsWith("content-length:")) {
                    contentLength = line.substringAfter(":").trim().toIntOrNull() ?: 0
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

            val hw = hardwareInspector.inspectLiveHardware()
            val liveLeases = resourceArbitrator.getActiveLeasesJson()
            val liveContended = resourceArbitrator.getContendedResourcesJson()

            val (statusCode, bodyJson) = when {
                method == "GET" && path == "/api/health" -> 200 to JSONObject()
                    .put("status", "ok")
                    .put("specification", "UDCA v1.1 Android Native Agent")
                    .put("nodeId", identity.nodeId)
                method == "GET" && path == "/api/v1/udca/node-manifest" ->
                    200 to identity.buildSignedManifest(hw)
                method == "GET" && path == "/api/v1/udca/state" ->
                    200 to identity.buildSignedStateSnapshot(hw, liveLeases, liveContended)
                method == "GET" && path == "/api/v1/android/hardware" ->
                    200 to hw.rawJson
                method == "GET" && path == "/api/v1/android/leases" ->
                    200 to resourceArbitrator.exportStateJson()
                method == "POST" && path == "/api/v1/android/leases" -> {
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
                                waitTimeoutSeconds = if (req.has("waitTimeoutSeconds")) req.optInt("waitTimeoutSeconds") else null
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
                    try {
                        val req = JSONObject(if (requestBody.isBlank()) "{}" else requestBody)
                        val leaseId = req.optString("leaseId", "").trim()
                        val (released, promoted) = resourceArbitrator.releaseLease(leaseId)
                        if (released == null) {
                            404 to JSONObject().put("error", "Lease not found")
                        } else {
                            val resp = JSONObject().put("released", released.toJson())
                            if (promoted != null) resp.put("promotedLease", promoted.toJson())
                            200 to resp
                        }
                    } catch (e: Exception) {
                        400 to JSONObject().put("error", e.message ?: "Invalid JSON")
                    }
                }
                method == "POST" && path == "/api/v1/android/resources/policy" -> {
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
                    var yieldedIds = emptyList<String>()
                    try {
                        if (requestBody.isNotBlank()) {
                            val req = JSONObject(requestBody)
                            val snap = req.optJSONObject("snapshot")
                            val payload = snap?.optJSONObject("payload")
                            val remoteNodeId = payload?.optString("nodeId", "") ?: ""
                            val remoteLeases = payload?.optJSONArray("activeLeases")
                            if (remoteNodeId.isNotEmpty() && remoteNodeId != identity.nodeId && remoteLeases != null) {
                                yieldedIds = resourceArbitrator.reconcileRemoteLeases(
                                    identity.nodeId,
                                    remoteNodeId,
                                    remoteLeases
                                )
                            }
                        }
                    } catch (_: Exception) {
                        // Ignore malformed optional peer snapshot payload on sync response
                    }
                    val updatedLeases = resourceArbitrator.getActiveLeasesJson()
                    val updatedContended = resourceArbitrator.getContendedResourcesJson()
                    200 to JSONObject()
                        .put("accepted", true)
                        .put("peerNodeId", identity.nodeId)
                        .put("localLeasesYielded", org.json.JSONArray(yieldedIds))
                        .put(
                            "peerStateSnapshot",
                            identity.buildSignedStateSnapshot(hw, updatedLeases, updatedContended)
                        )
                }
                else -> 404 to JSONObject()
                    .put("error", JSONObject().put("code", "NOT_FOUND").put("message", "Unknown path: $path"))
            }

            val bodyBytes = bodyJson.toString().toByteArray(Charsets.UTF_8)
            val statusText = when (statusCode) {
                200 -> "OK"
                201 -> "Created"
                202 -> "Accepted"
                400 -> "Bad Request"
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
