package org.sosc.udca.agent

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant

/**
 * Durable Enrolled Peer Trust Store & Local Operator Authentication Manager for Android UDCA v1.1 + SDIM.
 *
 * Security guarantees:
 * 1. Remote federation snapshots (`/api/v1/udca/federation/sync-state`) are NEVER trusted unless
 *    the sender is explicitly enrolled, NOT revoked, passes pinned Ed25519 verification,
 *    and strictly advances BOTH monotonic sequence number and timestamp watermarks.
 * 2. Supports chained SDIM key rotation (`applyPeerKeyRotation`) preserving replay watermarks,
 *    and fail-closed peer revocation (`revokePeer`) blocking re-enrollment and state sync.
 * 3. Enrolled peers and replay watermarks are persisted atomically with `.bak` crash recovery.
 * 4. Local administrative bearer token is wrapped via Android Keystore AES-256-GCM when available,
 *    stored with owner-only permissions, and checked in constant time.
 */
class AndroidPeerTrustStore(
    private val peersFile: File,
    private val tokenFile: File,
    private val keystoreProvider: SdimKeystoreProvider? = null
) {
    constructor(context: Context) : this(
        peersFile = File(context.filesDir, "udca_enrolled_peers.json"),
        tokenFile = File(context.filesDir, "udca_local_agent_token"),
        keystoreProvider = SdimKeystoreProvider(context)
    )

    data class EnrolledPeer(
        val nodeId: String,
        var publicKeyPem: String,
        val displayName: String,
        val enrolledAt: String,
        var lastSequenceNumber: Long = 0L,
        var lastCapturedAtMs: Long = 0L,
        var keyVersion: Int = 1,
        var assuranceTier: String = "tier0_software",
        var hardwareBacked: Boolean = false,
        var revoked: Boolean = false,
        var revokedReason: String? = null,
        var lastChallengeVerifiedAt: String? = null
    ) {
        fun toJson(): JSONObject {
            val obj = JSONObject()
                .put("nodeId", nodeId)
                .put("publicKeyPem", publicKeyPem)
                .put("displayName", displayName)
                .put("enrolledAt", enrolledAt)
                .put("lastSequenceNumber", lastSequenceNumber)
                .put("lastCapturedAtMs", lastCapturedAtMs)
                .put("keyVersion", keyVersion)
                .put("assuranceTier", assuranceTier)
                .put("hardwareBacked", hardwareBacked)
                .put("revoked", revoked)
            if (revokedReason != null) obj.put("revokedReason", revokedReason)
            if (lastChallengeVerifiedAt != null) obj.put("lastChallengeVerifiedAt", lastChallengeVerifiedAt)
            return obj
        }

        companion object {
            fun fromJson(obj: JSONObject): EnrolledPeer = EnrolledPeer(
                nodeId = obj.getString("nodeId"),
                publicKeyPem = obj.getString("publicKeyPem"),
                displayName = obj.optString("displayName", obj.getString("nodeId")),
                enrolledAt = obj.optString("enrolledAt", Instant.now().toString()),
                lastSequenceNumber = obj.optLong("lastSequenceNumber", 0L),
                lastCapturedAtMs = obj.optLong("lastCapturedAtMs", 0L),
                keyVersion = obj.optInt("keyVersion", 1).coerceAtLeast(1),
                assuranceTier = obj.optString("assuranceTier", "tier0_software"),
                hardwareBacked = obj.optBoolean("hardwareBacked", false),
                revoked = obj.optBoolean("revoked", false),
                revokedReason = obj.optString("revokedReason", "").ifBlank { null },
                lastChallengeVerifiedAt = obj.optString("lastChallengeVerifiedAt", "").ifBlank { null }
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
            val rawText = tokenFile.readText(Charsets.UTF_8).trim()
            if (rawText.startsWith("{") && keystoreProvider?.isAvailable == true) {
                try {
                    val env = JSONObject(rawText)
                    val unwrapped = keystoreProvider.unwrapSecret(env)?.toString(Charsets.UTF_8)?.trim()
                    if (!unwrapped.isNullOrEmpty() && unwrapped.length >= 32) return unwrapped
                } catch (_: Exception) {
                    // Fall through to regenerate if unreadable
                }
            } else if (rawText.length >= 32 && !rawText.startsWith("{")) {
                // Transparently upgrade plaintext token into Keystore-wrapped envelope on Android
                val wrapped = keystoreProvider?.wrapSecret(rawText.toByteArray(Charsets.UTF_8))
                if (wrapped != null) {
                    writeAtomically(tokenFile, wrapped.toString(2), ownerOnly = true)
                }
                return rawText
            }
        }
        val raw = ByteArray(32)
        SecureRandom().nextBytes(raw)
        val generated = raw.joinToString("") { "%02x".format(it) }
        val wrapped = keystoreProvider?.wrapSecret(generated.toByteArray(Charsets.UTF_8))
        writeAtomically(tokenFile, wrapped?.toString(2) ?: generated, ownerOnly = true)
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
    fun getPeer(nodeId: String): EnrolledPeer? = peers[nodeId]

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
        val existing = peers[peerNodeId]
        if (existing != null && existing.revoked) {
            throw SecurityException("Peer \"$peerNodeId\" is revoked under SDIM policy and cannot be re-enrolled.")
        }

        val pubPem = payload.getString("publicKeyPem").trim()
        val displayName = payload.optString("displayName", peerNodeId)
        val sdimObj = payload.optJSONObject("sdim")
        val peer = EnrolledPeer(
            nodeId = peerNodeId,
            publicKeyPem = pubPem,
            displayName = displayName,
            enrolledAt = existing?.enrolledAt ?: Instant.now().toString(),
            lastSequenceNumber = existing?.lastSequenceNumber ?: 0L,
            lastCapturedAtMs = existing?.lastCapturedAtMs ?: 0L,
            keyVersion = sdimObj?.optInt("keyVersion", existing?.keyVersion ?: 1) ?: (existing?.keyVersion ?: 1),
            assuranceTier = sdimObj?.optString("assuranceTier", existing?.assuranceTier ?: "tier0_software")
                ?: (existing?.assuranceTier ?: "tier0_software"),
            hardwareBacked = sdimObj?.optBoolean("hardwareBacked", existing?.hardwareBacked ?: false)
                ?: (existing?.hardwareBacked ?: false),
            revoked = false,
            revokedReason = null,
            lastChallengeVerifiedAt = existing?.lastChallengeVerifiedAt
        )
        peers[peerNodeId] = peer
        persistPeersToDisk()
        return peer
    }

    @Synchronized
    fun applyPeerKeyRotation(rotationRecord: JSONObject): EnrolledPeer {
        val payload = rotationRecord.optJSONObject("payload")
            ?: throw IllegalArgumentException("Rotation record missing payload.")
        val peerNodeId = payload.optString("logicalNodeId", "").trim()
        val existing = peers[peerNodeId]
            ?: throw SecurityException("Peer \"$peerNodeId\" is not enrolled in this trust store.")
        if (existing.revoked) {
            throw SecurityException("Peer \"$peerNodeId\" is revoked and cannot rotate keys.")
        }
        val check = NodeIdentityManager.verifyKeyRotationRecord(
            rotationRecord,
            existing.publicKeyPem,
            existing.keyVersion
        )
        if (!check.valid) {
            throw SecurityException(check.reason ?: "Key rotation record verification failed.")
        }
        existing.publicKeyPem = payload.getString("newPublicKeyPem").trim()
        existing.keyVersion = payload.getInt("toKeyVersion")
        persistPeersToDisk()
        return existing
    }

    @Synchronized
    fun revokePeer(nodeId: String, reason: String): EnrolledPeer? {
        val existing = peers[nodeId] ?: return null
        existing.revoked = true
        existing.revokedReason = reason.ifBlank { "SDIM credential revocation" }
        persistPeersToDisk()
        return existing
    }

    @Synchronized
    fun recordPeerChallengeLiveness(
        nodeId: String,
        assuranceTier: String?,
        hardwareBacked: Boolean
    ): EnrolledPeer? {
        val existing = peers[nodeId] ?: return null
        if (existing.revoked) return null
        existing.lastChallengeVerifiedAt = Instant.now().toString()
        if (!assuranceTier.isNullOrBlank()) {
            existing.assuranceTier = assuranceTier
        }
        existing.hardwareBacked = hardwareBacked
        persistPeersToDisk()
        return existing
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
        peers.values.filter { !it.revoked }.forEach { arr.put(it.nodeId) }
        return arr
    }

    /**
     * Authenticates an incoming remote UDCA v1.1 signed state snapshot against enrolled peers.
     * Enforces:
     *  - Enrolled peer check (rejects unknown peers)
     *  - Fail-closed SDIM revocation check (rejects revoked peers with `PEER_REVOKED`)
     *  - Pinned Ed25519 signature + canonical SHA-256 verification (supports rotated pinned keys)
     *  - Strict anti-replay protection requiring BOTH `seq > lastSequenceNumber` AND `capturedAtMs > lastCapturedAtMs`.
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

        if (enrolled.revoked) {
            return SnapshotAuthResult(
                false,
                peerNodeId,
                "PEER_REVOKED",
                "Peer \"$peerNodeId\" is revoked under SDIM policy (${enrolled.revokedReason ?: "revoked"})."
            )
        }

        val sigCheck = NodeIdentityManager.verifySignedEnvelope(snapshotEnvelope, enrolled.publicKeyPem)
        if (!sigCheck.valid) {
            return SnapshotAuthResult(
                false,
                peerNodeId,
                "INVALID_SIGNATURE",
                sigCheck.reason ?: "Ed25519 signature verification failed."
            )
        }

        if (!payload.has("sequenceNumber") || payload.isNull("sequenceNumber")) {
            return SnapshotAuthResult(false, peerNodeId, "INVALID_SEQUENCE", "Snapshot sequenceNumber is required and must be a positive integer.")
        }
        val seq = payload.optLong("sequenceNumber", -1L)
        if (seq <= 0L) {
            return SnapshotAuthResult(
                false,
                peerNodeId,
                "INVALID_SEQUENCE",
                "Snapshot sequenceNumber must be strictly positive (received $seq)."
            )
        }

        val capturedAtStr = payload.optString("capturedAt", "")
        val capturedAtMs = parseIsoTimestampMs(capturedAtStr)
        if (capturedAtMs == null || capturedAtMs <= 0L) {
            return SnapshotAuthResult(false, peerNodeId, "INVALID_TIMESTAMP", "Snapshot capturedAt must be valid ISO-8601.")
        }

        if (enrolled.lastSequenceNumber > 0L &&
            (seq <= enrolled.lastSequenceNumber || capturedAtMs <= enrolled.lastCapturedAtMs)
        ) {
            return SnapshotAuthResult(
                false,
                peerNodeId,
                "REPLAY_REJECTED",
                "Stale or replayed state snapshot rejected (seq=$seq vs last=${enrolled.lastSequenceNumber}, capturedAtMs=$capturedAtMs vs last=${enrolled.lastCapturedAtMs})."
            )
        }

        enrolled.lastSequenceNumber = seq
        enrolled.lastCapturedAtMs = capturedAtMs
        persistPeersToDisk()

        return SnapshotAuthResult(accepted = true, peerNodeId = peerNodeId)
    }

    private fun readValidJsonObject(file: File): JSONObject? {
        if (!file.exists() || !file.isFile) return null
        return try {
            JSONObject(file.readText(Charsets.UTF_8))
        } catch (_: Exception) {
            null
        }
    }

    private fun loadPeersFromDisk() {
        val backup = File(peersFile.parentFile, "${peersFile.name}.bak")
        val root = readValidJsonObject(peersFile) ?: readValidJsonObject(backup) ?: return
        val arr = root.optJSONArray("peers") ?: return
        for (i in 0 until arr.length()) {
            try {
                val p = EnrolledPeer.fromJson(arr.getJSONObject(i))
                peers[p.nodeId] = p
            } catch (_: Exception) {
                // Skip malformed entry while preserving remaining valid peers
            }
        }
    }

    private fun persistPeersToDisk() {
        val arr = JSONArray()
        peers.values.forEach { arr.put(it.toJson()) }
        val root = JSONObject()
            .put("version", 2)
            .put("updatedAt", Instant.now().toString())
            .put("peers", arr)
        val serialized = root.toString(2)
        if (peersFile.exists() && readValidJsonObject(peersFile) != null) {
            val bak = File(peersFile.parentFile, "${peersFile.name}.bak")
            writeAtomically(bak, peersFile.readText(Charsets.UTF_8), ownerOnly = true)
        }
        writeAtomically(peersFile, serialized, ownerOnly = true)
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
