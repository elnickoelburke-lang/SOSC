package org.sosc.udca.agent

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant

/**
 * Durable Enrolled Peer Trust Store & Local Operator Authentication Manager for Android UDCA v1.1.
 *
 * Security guarantees:
 * 1. Remote federation snapshots (`/api/v1/udca/federation/sync-state`) are NEVER trusted unless
 *    the sender is explicitly enrolled in this trust store, passes pinned Ed25519 verification,
 *    and satisfies monotonic sequence / timestamp anti-replay checks.
 * 2. Local administrative & lease mutation endpoints require a high-entropy bearer token stored
 *    exclusively in app-private storage (owner-only permissions) and checked in constant time.
 */
class AndroidPeerTrustStore(
    private val peersFile: File,
    private val tokenFile: File
) {
    constructor(context: Context) : this(
        peersFile = File(context.filesDir, "udca_enrolled_peers.json"),
        tokenFile = File(context.filesDir, "udca_local_agent_token")
    )

    data class EnrolledPeer(
        val nodeId: String,
        val publicKeyPem: String,
        val displayName: String,
        val enrolledAt: String,
        var lastSequenceNumber: Long = 0L,
        var lastCapturedAtMs: Long = 0L
    ) {
        fun toJson(): JSONObject = JSONObject()
            .put("nodeId", nodeId)
            .put("publicKeyPem", publicKeyPem)
            .put("displayName", displayName)
            .put("enrolledAt", enrolledAt)
            .put("lastSequenceNumber", lastSequenceNumber)
            .put("lastCapturedAtMs", lastCapturedAtMs)

        companion object {
            fun fromJson(obj: JSONObject): EnrolledPeer = EnrolledPeer(
                nodeId = obj.getString("nodeId"),
                publicKeyPem = obj.getString("publicKeyPem"),
                displayName = obj.optString("displayName", obj.getString("nodeId")),
                enrolledAt = obj.optString("enrolledAt", Instant.now().toString()),
                lastSequenceNumber = obj.optLong("lastSequenceNumber", 0L),
                lastCapturedAtMs = obj.optLong("lastCapturedAtMs", 0L)
            )
        }
    }

    data class SnapshotAuthResult(
        val accepted: Boolean,
        val peerNodeId: String? = null,
        val errorCode: String? = null,
        val errorMessage: String? = null
    )

    private val peers = linkedMapOf<String, EnrolledPeer>()
    val localAgentToken: String

    init {
        localAgentToken = loadOrCreateToken()
        loadPeersFromDisk()
    }

    private fun loadOrCreateToken(): String {
        if (tokenFile.exists()) {
            val existing = tokenFile.readText(Charsets.UTF_8).trim()
            if (existing.length >= 32) return existing
        }
        val raw = ByteArray(32)
        SecureRandom().nextBytes(raw)
        val generated = raw.joinToString("") { "%02x".format(it) }
        writeAtomically(tokenFile, generated, ownerOnly = true)
        return generated
    }

    fun verifyBearerToken(authHeader: String?): Boolean {
        if (authHeader.isNullOrBlank()) return false
        val prefix = "Bearer "
        if (!authHeader.startsWith(prefix, ignoreCase = true)) return false
        val supplied = authHeader.substring(prefix.length).trim()
        if (supplied.isEmpty()) return false
        return MessageDigest.isEqual(
            supplied.toByteArray(Charsets.UTF_8),
            localAgentToken.toByteArray(Charsets.UTF_8)
        )
    }

    @Synchronized
    fun enrollVerifiedPeer(manifestEnvelope: JSONObject, localNodeId: String): EnrolledPeer {
        val verify = NodeIdentityManager.verifySignedEnvelope(manifestEnvelope)
        if (!verify.valid) {
            throw SecurityException("Manifest verification failed: ${verify.reason}")
        }
        val payload = manifestEnvelope.getJSONObject("payload")
        val peerNodeId = payload.getString("nodeId")
        if (peerNodeId == localNodeId) {
            throw IllegalArgumentException("Self-peering is not permitted ($localNodeId).")
        }
        val pubPem = payload.getString("publicKeyPem").trim()
        val displayName = payload.optString("displayName", peerNodeId)

        val existing = peers[peerNodeId]
        val peer = EnrolledPeer(
            nodeId = peerNodeId,
            publicKeyPem = pubPem,
            displayName = displayName,
            enrolledAt = existing?.enrolledAt ?: Instant.now().toString(),
            lastSequenceNumber = existing?.lastSequenceNumber ?: 0L,
            lastCapturedAtMs = existing?.lastCapturedAtMs ?: 0L
        )
        peers[peerNodeId] = peer
        persistPeersToDisk()
        return peer
    }

    @Synchronized
    fun removePeer(nodeId: String): Boolean {
        val removed = peers.remove(nodeId) != null
        if (removed) persistPeersToDisk()
        return removed
    }

    @Synchronized
    fun listPeers(): List<EnrolledPeer> = peers.values.toList()

    @Synchronized
    fun listPeerIdsJson(): JSONArray {
        val arr = JSONArray()
        peers.keys.forEach { arr.put(it) }
        return arr
    }

    /**
     * Authenticates an incoming remote UDCA v1.1 signed state snapshot against enrolled peers.
     * Enforces:
     *  - Enrolled peer check (rejects unknown peers)
     *  - Pinned Ed25519 signature + SPKI fingerprint + canonical SHA-256 verification
     *  - Monotonic sequence / timestamp anti-replay protection
     */
    @Synchronized
    fun verifyEnrolledPeerStateSnapshot(
        snapshotEnvelope: JSONObject?,
        localNodeId: String
    ): SnapshotAuthResult {
        if (snapshotEnvelope == null) {
            return SnapshotAuthResult(false, null, "MISSING_SNAPSHOT", "Signed peer state snapshot is required.")
        }
        val payload = snapshotEnvelope.optJSONObject("payload")
            ?: return SnapshotAuthResult(false, null, "INVALID_SNAPSHOT", "Snapshot missing payload.")
        val peerNodeId = payload.optString("nodeId", "").trim()
        if (peerNodeId.isEmpty()) {
            return SnapshotAuthResult(false, null, "INVALID_SNAPSHOT", "Snapshot missing payload.nodeId.")
        }
        if (peerNodeId == localNodeId) {
            return SnapshotAuthResult(false, peerNodeId, "SELF_SYNC_REJECTED", "Cannot ingest local node snapshot as remote peer.")
        }

        val enrolled = peers[peerNodeId]
            ?: return SnapshotAuthResult(
                false,
                peerNodeId,
                "PEER_NOT_ENROLLED",
                "Peer \"$peerNodeId\" is not enrolled in this Android agent's trust store."
            )

        val sigCheck = NodeIdentityManager.verifySignedEnvelope(snapshotEnvelope, enrolled.publicKeyPem)
        if (!sigCheck.valid) {
            return SnapshotAuthResult(
                false,
                peerNodeId,
                "INVALID_SIGNATURE",
                sigCheck.reason ?: "Ed25519 signature verification failed."
            )
        }

        val seq = payload.optLong("sequenceNumber", 0L)
        val capturedAtStr = payload.optString("capturedAt", "")
        val capturedAtMs = parseIsoTimestampMs(capturedAtStr)
        if (capturedAtMs == null) {
            return SnapshotAuthResult(false, peerNodeId, "INVALID_TIMESTAMP", "Snapshot capturedAt must be valid ISO-8601.")
        }

        if (enrolled.lastSequenceNumber > 0L && seq <= enrolled.lastSequenceNumber && capturedAtMs <= enrolled.lastCapturedAtMs) {
            return SnapshotAuthResult(
                false,
                peerNodeId,
                "REPLAY_REJECTED",
                "Stale or replayed state snapshot rejected (seq=$seq <= last=${enrolled.lastSequenceNumber})."
            )
        }

        enrolled.lastSequenceNumber = seq
        enrolled.lastCapturedAtMs = capturedAtMs
        persistPeersToDisk()

        return SnapshotAuthResult(accepted = true, peerNodeId = peerNodeId)
    }

    private fun loadPeersFromDisk() {
        if (!peersFile.exists()) return
        try {
            val root = JSONObject(peersFile.readText(Charsets.UTF_8))
            val arr = root.optJSONArray("peers") ?: return
            for (i in 0 until arr.length()) {
                val p = EnrolledPeer.fromJson(arr.getJSONObject(i))
                peers[p.nodeId] = p
            }
        } catch (_: Exception) {
            // Preserve fail-closed empty peer store if file is unreadable
        }
    }

    private fun persistPeersToDisk() {
        val arr = JSONArray()
        peers.values.forEach { arr.put(it.toJson()) }
        val root = JSONObject()
            .put("version", 1)
            .put("updatedAt", Instant.now().toString())
            .put("peers", arr)
        writeAtomically(peersFile, root.toString(2), ownerOnly = true)
    }

    companion object {
        fun parseIsoTimestampMs(iso: String?): Long? {
            if (iso.isNullOrBlank()) return null
            return try {
                Instant.parse(iso.trim()).toEpochMilli()
            } catch (_: Exception) {
                null
            }
        }

        internal fun writeAtomically(target: File, content: String, ownerOnly: Boolean = true) {
            target.parentFile?.mkdirs()
            val tmp = File(target.parentFile, "${target.name}.tmp")
            tmp.writeText(content, Charsets.UTF_8)
            if (ownerOnly) {
                tmp.setReadable(false, false)
                tmp.setReadable(true, true)
                tmp.setWritable(false, false)
                tmp.setWritable(true, true)
            }
            if (!tmp.renameTo(target)) {
                target.writeText(content, Charsets.UTF_8)
                tmp.delete()
            }
        }
    }
}
