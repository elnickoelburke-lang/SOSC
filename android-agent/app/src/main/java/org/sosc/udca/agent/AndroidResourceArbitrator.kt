package org.sosc.udca.agent

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.time.Instant
import java.util.UUID

/**
 * Stage 5 & Stage 6 Unified Resource Coordination Arbitrator for Android Hardware Interfaces.
 *
 * Guarantees:
 * 1. Explicit per-resource access policies: SHARED, SERIALIZED (priority wait queue + auto-promotion),
 *    and EXCLUSIVE_REJECT.
 * 2. Durable crash-safe persistence (atomic `.tmp` swap + `.bak` fallback against interrupted writes)
 *    for policies, active & historical leases, priority queues, expiry timestamps, and federation
 *    ownership records.
 * 3. Canonical cross-node precedence byte-for-byte identical to SoSC Core
 *    (`src/core/udca/coordination.ts::compareLeasePrecedence`):
 *      (1) Higher priority wins
 *      (2) Earlier acquiredAt timestamp wins
 *      (3) Lexicographically smaller holderNodeId wins
 *      (4) Identical leaseId is the same ownership record
 *      (5) Expired, revoked, or yielded leases cannot retain ownership
 * 4. Anti-split-brain hardware fencing: when a local exclusive lease yields to a higher-precedence
 *    remote owner after partition/reconnect, the resource enters fail-safe `fenced_conflict` quarantine
 *    until hardware release is explicitly acknowledged via `acknowledgeHardwareFence`.
 * 5. Caller ownership validation on release & renewal (unauthorized actors are rejected).
 */
class AndroidResourceArbitrator(
    private val localNodeId: String = "udca:node:local",
    private val storageFile: File? = null,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    enum class AccessPolicy(val wireValue: String) {
        SHARED("shared"),
        SERIALIZED("serialized"),
        EXCLUSIVE_REJECT("exclusive_reject");

        companion object {
            fun fromWire(raw: String?): AccessPolicy {
                return when (raw?.trim()?.lowercase()) {
                    "shared" -> SHARED
                    "exclusive_reject" -> EXCLUSIVE_REJECT
                    else -> SERIALIZED
                }
            }
        }
    }

    data class ResourcePolicy(
        val resourceKey: String,
        val policy: AccessPolicy,
        val maxSharedHolders: Int = 1,
        val defaultWaitTimeoutSeconds: Int = 30
    ) {
        fun toJson(): JSONObject = JSONObject()
            .put("resourceKey", resourceKey)
            .put("policy", policy.wireValue)
            .put("maxSharedHolders", maxSharedHolders)
            .put("defaultWaitTimeoutSeconds", defaultWaitTimeoutSeconds)

        companion object {
            fun fromJson(obj: JSONObject): ResourcePolicy = ResourcePolicy(
                resourceKey = obj.getString("resourceKey"),
                policy = AccessPolicy.fromWire(obj.optString("policy")),
                maxSharedHolders = obj.optInt("maxSharedHolders", 1),
                defaultWaitTimeoutSeconds = obj.optInt("defaultWaitTimeoutSeconds", 30)
            )
        }
    }

    data class ResourceLease(
        val leaseId: String,
        val resourceKey: String,
        val holderSubsystem: String,
        val holderNodeId: String,
        val mode: String,
        val priority: Int,
        val state: String,
        val acquiredAtMs: Long,
        val expiresAtMs: Long,
        val purpose: String
    ) {
        fun acquiredAtIso(): String = Instant.ofEpochMilli(acquiredAtMs).toString()

        fun toJson(): JSONObject = JSONObject()
            .put("leaseId", leaseId)
            .put("resourceKey", resourceKey)
            .put("ownerSystemId", "sys.android.$holderNodeId")
            .put("holderSystemId", holderSubsystem)
            .put("holderNodeId", holderNodeId)
            .put("mode", mode)
            .put("priority", priority)
            .put("state", state)
            .put("acquiredAt", acquiredAtIso())
            .put("expiresAt", Instant.ofEpochMilli(expiresAtMs).toString())
            .put("purpose", purpose)

        companion object {
            fun fromJson(obj: JSONObject, fallbackNodeId: String): ResourceLease {
                val acqMs = AndroidPeerTrustStore.parseIsoTimestampMs(obj.optString("acquiredAt"))
                    ?: obj.optLong("acquiredAtMs", System.currentTimeMillis())
                val expMs = AndroidPeerTrustStore.parseIsoTimestampMs(obj.optString("expiresAt"))
                    ?: obj.optLong("expiresAtMs", acqMs + 30_000L)
                return ResourceLease(
                    leaseId = obj.getString("leaseId"),
                    resourceKey = obj.getString("resourceKey"),
                    holderSubsystem = obj.optString("holderSystemId", obj.optString("holderNodeId", "unknown")),
                    holderNodeId = obj.optString("holderNodeId", fallbackNodeId).ifBlank { fallbackNodeId },
                    mode = obj.optString("mode", "exclusive"),
                    priority = obj.optInt("priority", 50),
                    state = obj.optString("state", "active"),
                    acquiredAtMs = acqMs,
                    expiresAtMs = expMs,
                    purpose = obj.optString("purpose", "hardware_access")
                )
            }
        }
    }

    data class WaitQueueEntry(
        val queueId: String,
        val resourceKey: String,
        val requesterSubsystem: String,
        val holderNodeId: String,
        val priority: Int,
        val ttlSeconds: Int,
        val purpose: String,
        val enqueuedAtMs: Long,
        val waitExpiresAtMs: Long,
        var state: String
    ) {
        fun toJson(): JSONObject = JSONObject()
            .put("queueId", queueId)
            .put("resourceKey", resourceKey)
            .put("requesterSystemId", requesterSubsystem)
            .put("holderNodeId", holderNodeId)
            .put("priority", priority)
            .put("ttlSeconds", ttlSeconds)
            .put("purpose", purpose)
            .put("enqueuedAt", Instant.ofEpochMilli(enqueuedAtMs).toString())
            .put("waitExpiresAt", Instant.ofEpochMilli(waitExpiresAtMs).toString())
            .put("state", state)

        companion object {
            fun fromJson(obj: JSONObject, fallbackNodeId: String): WaitQueueEntry {
                val enqMs = AndroidPeerTrustStore.parseIsoTimestampMs(obj.optString("enqueuedAt"))
                    ?: System.currentTimeMillis()
                val waitExpMs = AndroidPeerTrustStore.parseIsoTimestampMs(obj.optString("waitExpiresAt"))
                    ?: (enqMs + 30_000L)
                return WaitQueueEntry(
                    queueId = obj.getString("queueId"),
                    resourceKey = obj.getString("resourceKey"),
                    requesterSubsystem = obj.optString("requesterSystemId", obj.optString("requesterNodeId", "unknown")),
                    holderNodeId = obj.optString("holderNodeId", fallbackNodeId).ifBlank { fallbackNodeId },
                    priority = obj.optInt("priority", 50),
                    ttlSeconds = obj.optInt("ttlSeconds", 30),
                    purpose = obj.optString("purpose", "hardware_access"),
                    enqueuedAtMs = enqMs,
                    waitExpiresAtMs = waitExpMs,
                    state = obj.optString("state", "waiting")
                )
            }
        }
    }

    data class FederationOwnershipRecord(
        val resourceKey: String,
        val authoritativeNodeId: String,
        val authoritativeLeaseId: String,
        val mode: String,
        val priority: Int,
        val acquiredAtMs: Long,
        val expiresAtMs: Long,
        val verifiedAtMs: Long,
        val splitBrainDetected: Boolean,
        val fencedLocalLeaseId: String? = null,
        val fenceAcknowledged: Boolean = true
    ) {
        fun toJson(): JSONObject = JSONObject()
            .put("resourceKey", resourceKey)
            .put("authoritativeNodeId", authoritativeNodeId)
            .put("authoritativeLeaseId", authoritativeLeaseId)
            .put("mode", mode)
            .put("priority", priority)
            .put("acquiredAt", Instant.ofEpochMilli(acquiredAtMs).toString())
            .put("expiresAt", Instant.ofEpochMilli(expiresAtMs).toString())
            .put("verifiedAt", Instant.ofEpochMilli(verifiedAtMs).toString())
            .put("splitBrainDetected", splitBrainDetected)
            .put("fencedLocalLeaseId", fencedLocalLeaseId ?: JSONObject.NULL)
            .put("fenceAcknowledged", fenceAcknowledged)

        companion object {
            fun fromJson(obj: JSONObject): FederationOwnershipRecord {
                val acq = AndroidPeerTrustStore.parseIsoTimestampMs(obj.optString("acquiredAt")) ?: 0L
                val exp = AndroidPeerTrustStore.parseIsoTimestampMs(obj.optString("expiresAt")) ?: 0L
                val ver = AndroidPeerTrustStore.parseIsoTimestampMs(obj.optString("verifiedAt")) ?: 0L
                val fencedId = if (obj.isNull("fencedLocalLeaseId")) null else obj.optString("fencedLocalLeaseId", "").ifBlank { null }
                return FederationOwnershipRecord(
                    resourceKey = obj.getString("resourceKey"),
                    authoritativeNodeId = obj.getString("authoritativeNodeId"),
                    authoritativeLeaseId = obj.getString("authoritativeLeaseId"),
                    mode = obj.optString("mode", "exclusive"),
                    priority = obj.optInt("priority", 50),
                    acquiredAtMs = acq,
                    expiresAtMs = exp,
                    verifiedAtMs = ver,
                    splitBrainDetected = obj.optBoolean("splitBrainDetected", false),
                    fencedLocalLeaseId = fencedId,
                    fenceAcknowledged = obj.optBoolean("fenceAcknowledged", true)
                )
            }
        }
    }

    data class ReconciliationOutcome(
        val yieldedLeaseIds: List<String>,
        val splitBrainResources: List<String>
    )

    data class ArbitrationResult(
        val granted: Boolean,
        val outcome: String, // "granted" | "queued" | "rejected"
        val effectivePolicy: AccessPolicy,
        val lease: ResourceLease? = null,
        val queueEntry: WaitQueueEntry? = null,
        val queuePosition: Int? = null,
        val preemptedLeaseIds: List<String> = emptyList(),
        val reason: String
    ) {
        fun toJson(): JSONObject {
            val obj = JSONObject()
                .put("granted", granted)
                .put("outcome", outcome)
                .put("effectivePolicy", effectivePolicy.wireValue)
                .put("preemptedLeaseIds", JSONArray(preemptedLeaseIds))
                .put("reason", reason)
            if (lease != null) obj.put("lease", lease.toJson())
            if (queueEntry != null) obj.put("queueEntry", queueEntry.toJson())
            if (queuePosition != null) obj.put("queuePosition", queuePosition)
            return obj
        }
    }

    data class HandoffRecord(
        val handoffId: String,
        val resourceKey: String,
        val sourceLeaseId: String,
        val fromSubsystem: String,
        val toSubsystem: String,
        val toNodeId: String,
        val reason: String,
        var status: String, // "pending_drain" | "completed" | "cancelled" | "failed"
        val initiatedAtMs: Long,
        var completedAtMs: Long? = null,
        var newLeaseId: String? = null
    ) {
        fun toJson(): JSONObject = JSONObject()
            .put("handoffId", handoffId)
            .put("resourceKey", resourceKey)
            .put("sourceLeaseId", sourceLeaseId)
            .put("fromSubsystem", fromSubsystem)
            .put("toSubsystem", toSubsystem)
            .put("toNodeId", toNodeId)
            .put("reason", reason)
            .put("status", status)
            .put("initiatedAt", Instant.ofEpochMilli(initiatedAtMs).toString())
            .put("completedAt", completedAtMs?.let { Instant.ofEpochMilli(it).toString() } ?: JSONObject.NULL)
            .put("newLeaseId", newLeaseId ?: JSONObject.NULL)
    }

    data class ReservationRecord(
        val reservationId: String,
        val resourceKey: String,
        val requesterSubsystem: String,
        val holderNodeId: String,
        val priority: Int,
        val purpose: String,
        val startsAtMs: Long,
        val endsAtMs: Long,
        var status: String, // "scheduled" | "active" | "completed" | "cancelled" | "expired"
        var activatedLeaseId: String? = null
    ) {
        fun toJson(): JSONObject = JSONObject()
            .put("reservationId", reservationId)
            .put("resourceKey", resourceKey)
            .put("requesterSubsystem", requesterSubsystem)
            .put("holderNodeId", holderNodeId)
            .put("priority", priority)
            .put("purpose", purpose)
            .put("startsAt", Instant.ofEpochMilli(startsAtMs).toString())
            .put("endsAt", Instant.ofEpochMilli(endsAtMs).toString())
            .put("status", status)
            .put("activatedLeaseId", activatedLeaseId ?: JSONObject.NULL)
    }

    data class LeaseOperationResult(
        val allowed: Boolean,
        val lease: ResourceLease? = null,
        val promotedLease: ResourceLease? = null,
        val errorCode: String? = null,
        val message: String
    )

    data class PrecedenceKey(
        val priority: Int,
        val acquiredAtIso: String,
        val holderNodeId: String
    )

    private val policies = linkedMapOf(
        "usb.host.otg" to ResourcePolicy("usb.host.otg", AccessPolicy.SERIALIZED, 1, 30),
        "radio.ble_gatt" to ResourcePolicy("radio.ble_gatt", AccessPolicy.SERIALIZED, 1, 30),
        "radio.nfc" to ResourcePolicy("radio.nfc", AccessPolicy.SERIALIZED, 1, 20),
        "media.camera" to ResourcePolicy("media.camera", AccessPolicy.EXCLUSIVE_REJECT, 1, 15),
        "media.microphone" to ResourcePolicy("media.microphone", AccessPolicy.EXCLUSIVE_REJECT, 1, 15),
        "sensor.array" to ResourcePolicy("sensor.array", AccessPolicy.SHARED, 8, 15),
        "location.gnss" to ResourcePolicy("location.gnss", AccessPolicy.SHARED, 8, 15)
    )

    private val leases = linkedMapOf<String, ResourceLease>()
    private val waitQueue = linkedMapOf<String, WaitQueueEntry>()
    private val federationOwnership = linkedMapOf<String, FederationOwnershipRecord>()
    private val handoffs = linkedMapOf<String, HandoffRecord>()
    private val reservations = linkedMapOf<String, ReservationRecord>()

    init {
        hydrateFromDisk()
        sweepExpired()
    }

    @Synchronized
    fun setPolicy(
        resourceKey: String,
        policy: AccessPolicy,
        maxSharedHolders: Int = if (policy == AccessPolicy.SHARED) 4 else 1,
        defaultWaitTimeoutSeconds: Int = 30
    ): ResourcePolicy {
        val safeMax = if (policy == AccessPolicy.SHARED) maxSharedHolders.coerceIn(1, 64) else 1
        val safeWait = defaultWaitTimeoutSeconds.coerceIn(1, 3600)
        val def = ResourcePolicy(resourceKey.trim(), policy, safeMax, safeWait)
        policies[def.resourceKey] = def
        persistToDisk()
        return def
    }

    @Synchronized
    fun getPolicy(resourceKey: String): ResourcePolicy {
        return policies[resourceKey] ?: ResourcePolicy(resourceKey, AccessPolicy.SERIALIZED, 1, 30)
    }

    @Synchronized
    fun isResourceFenced(resourceKey: String): Boolean {
        val rec = federationOwnership[resourceKey] ?: return false
        return !rec.fenceAcknowledged
    }

    /**
     * Hardware subsystem explicitly acknowledges that the yielded local hardware handle
     * (e.g. USB interface claim or BLE GATT session) has been physically closed and released.
     * Requires both `physicalHandleReleased == true` and matching `leaseId` when a fenced local lease exists.
     */
    @Synchronized
    fun acknowledgeHardwareFence(
        resourceKey: String,
        leaseId: String? = null,
        physicalHandleReleased: Boolean = true
    ): Boolean {
        if (!physicalHandleReleased) return false
        val rec = federationOwnership[resourceKey] ?: return false
        if (rec.fencedLocalLeaseId != null && (leaseId.isNullOrBlank() || rec.fencedLocalLeaseId != leaseId)) {
            return false
        }
        federationOwnership[resourceKey] = rec.copy(fenceAcknowledged = true)
        persistToDisk()
        return true
    }

    @Synchronized
    fun sweepExpired(): List<ResourceLease> {
        val now = clockMs()
        val affectedResources = linkedSetOf<String>()
        var mutated = false

        for ((id, lease) in leases.entries.map { it.key to it.value }) {
            if (lease.state == "active" && lease.expiresAtMs <= now) {
                leases[id] = lease.copy(state = "expired")
                affectedResources.add(lease.resourceKey)
                mutated = true
            }
        }

        for (entry in waitQueue.values) {
            if (entry.state == "waiting" && entry.waitExpiresAtMs <= now) {
                entry.state = "timed_out"
                mutated = true
            }
        }

        // Prune expired remote federation ownership records only if hardware fence is already acknowledged
        for ((resKey, owner) in federationOwnership.entries.map { it.key to it.value }) {
            if (owner.expiresAtMs <= now && owner.fenceAcknowledged) {
                federationOwnership.remove(resKey)
                affectedResources.add(resKey)
                mutated = true
            }
        }

        val promoted = mutableListOf<ResourceLease>()
        for (resKey in affectedResources) {
            promoteNextQueued(resKey)?.let {
                promoted.add(it)
                mutated = true
            }
        }
        if (mutated) {
            persistToDisk()
        }
        return promoted
    }

    @Synchronized
    fun requestLease(
        resourceKey: String,
        holderSubsystem: String,
        priority: Int = 50,
        ttlSeconds: Int = 30,
        purpose: String = "hardware_access",
        queueIfBusy: Boolean? = null,
        waitTimeoutSeconds: Int? = null,
        holderNodeId: String = localNodeId,
        allowPreemption: Boolean = false
    ): ArbitrationResult {
        sweepExpired()
        val now = clockMs()
        val policy = getPolicy(resourceKey)
        val safeTtl = ttlSeconds.coerceIn(1, 3600)
        val safeNodeId = holderNodeId.ifBlank { localNodeId }

        // Fail-safe anti-split-brain fence check: never grant exclusive access while hardware fence is unacknowledged
        val fedOwner = federationOwnership[resourceKey]
        if (fedOwner != null && !fedOwner.fenceAcknowledged) {
            return ArbitrationResult(
                granted = false,
                outcome = "rejected",
                effectivePolicy = policy.policy,
                reason = "Resource $resourceKey is quarantined in split-brain hardware fence (local lease ${fedOwner.fencedLocalLeaseId} yielded to ${fedOwner.authoritativeNodeId}). Acknowledge physical hardware release before resuming."
            )
        }
        if (fedOwner != null && fedOwner.authoritativeNodeId != localNodeId && fedOwner.expiresAtMs > now && fedOwner.mode == "exclusive") {
            return ArbitrationResult(
                granted = false,
                outcome = "rejected",
                effectivePolicy = policy.policy,
                reason = "Authoritative federation ownership for $resourceKey is currently held by verified remote peer ${fedOwner.authoritativeNodeId} (lease ${fedOwner.authoritativeLeaseId})."
            )
        }

        val active = leases.values.filter { it.resourceKey == resourceKey && it.state == "active" }

        if (policy.policy == AccessPolicy.SHARED) {
            if (active.size < policy.maxSharedHolders) {
                val lease = ResourceLease(
                    leaseId = "lease.and.${UUID.randomUUID().toString().substring(0, 8)}",
                    resourceKey = resourceKey,
                    holderSubsystem = holderSubsystem,
                    holderNodeId = safeNodeId,
                    mode = "shared",
                    priority = priority,
                    state = "active",
                    acquiredAtMs = now,
                    expiresAtMs = now + safeTtl * 1000L,
                    purpose = purpose
                )
                leases[lease.leaseId] = lease
                persistToDisk()
                return ArbitrationResult(
                    granted = true,
                    outcome = "granted",
                    effectivePolicy = policy.policy,
                    lease = lease,
                    reason = "Granted shared lease (${active.size + 1}/${policy.maxSharedHolders}) on $resourceKey."
                )
            }
            return ArbitrationResult(
                granted = false,
                outcome = "rejected",
                effectivePolicy = policy.policy,
                reason = "Shared capacity (${policy.maxSharedHolders}) exhausted on $resourceKey."
            )
        }

        if (active.isEmpty()) {
            val lease = ResourceLease(
                leaseId = "lease.and.${UUID.randomUUID().toString().substring(0, 8)}",
                resourceKey = resourceKey,
                holderSubsystem = holderSubsystem,
                holderNodeId = safeNodeId,
                mode = "exclusive",
                priority = priority,
                state = "active",
                acquiredAtMs = now,
                expiresAtMs = now + safeTtl * 1000L,
                purpose = purpose
            )
            leases[lease.leaseId] = lease
            persistToDisk()
            return ArbitrationResult(
                granted = true,
                outcome = "granted",
                effectivePolicy = policy.policy,
                lease = lease,
                reason = "Granted exclusive lease on $resourceKey."
            )
        }

        val currentHolder = active.first()

        // Local priority preemption parity with TypeScript ResourceArbitrator
        if (allowPreemption && active.all { priority > it.priority }) {
            val preemptedIds = mutableListOf<String>()
            for (holder in active) {
                leases[holder.leaseId] = holder.copy(state = "preempted")
                preemptedIds.add(holder.leaseId)
            }
            val lease = ResourceLease(
                leaseId = "lease.and.${UUID.randomUUID().toString().substring(0, 8)}",
                resourceKey = resourceKey,
                holderSubsystem = holderSubsystem,
                holderNodeId = safeNodeId,
                mode = "exclusive",
                priority = priority,
                state = "active",
                acquiredAtMs = now,
                expiresAtMs = now + safeTtl * 1000L,
                purpose = purpose
            )
            leases[lease.leaseId] = lease
            persistToDisk()
            return ArbitrationResult(
                granted = true,
                outcome = "granted",
                effectivePolicy = policy.policy,
                lease = lease,
                preemptedLeaseIds = preemptedIds,
                reason = "Granted exclusive lease on $resourceKey by priority preemption (p=$priority) over ${preemptedIds.size} lower-priority lease(s)."
            )
        }

        if (policy.policy == AccessPolicy.EXCLUSIVE_REJECT) {
            return ArbitrationResult(
                granted = false,
                outcome = "rejected",
                effectivePolicy = policy.policy,
                reason = "Resource $resourceKey enforces exclusive_reject and is held by ${currentHolder.holderSubsystem}."
            )
        }

        // SERIALIZED policy: enqueue if queueIfBusy is true or defaulted true
        val shouldQueue = queueIfBusy ?: true
        if (!shouldQueue) {
            return ArbitrationResult(
                granted = false,
                outcome = "rejected",
                effectivePolicy = policy.policy,
                reason = "Resource $resourceKey is busy (held by ${currentHolder.holderSubsystem}) and queuing was disabled."
            )
        }

        val waitSec = (waitTimeoutSeconds ?: policy.defaultWaitTimeoutSeconds).coerceIn(1, 3600)
        val entry = WaitQueueEntry(
            queueId = "queue.and.${UUID.randomUUID().toString().substring(0, 8)}",
            resourceKey = resourceKey,
            requesterSubsystem = holderSubsystem,
            holderNodeId = safeNodeId,
            priority = priority,
            ttlSeconds = safeTtl,
            purpose = purpose,
            enqueuedAtMs = now,
            waitExpiresAtMs = now + waitSec * 1000L,
            state = "waiting"
        )
        waitQueue[entry.queueId] = entry
        persistToDisk()
        val ordered = waitingForResource(resourceKey)
        val position = ordered.indexOfFirst { it.queueId == entry.queueId } + 1

        return ArbitrationResult(
            granted = false,
            outcome = "queued",
            effectivePolicy = policy.policy,
            queueEntry = entry,
            queuePosition = position,
            reason = "Resource $resourceKey is serialized; request queued at position $position behind ${currentHolder.holderSubsystem}."
        )
    }

    /**
     * Releases a lease ONLY if the caller holds the lease or is an authenticated operator admin.
     */
    @Synchronized
    fun releaseLeaseAuthorized(
        leaseId: String,
        actorSubsystem: String?,
        isOperatorAdmin: Boolean = false
    ): LeaseOperationResult {
        sweepExpired()
        val existing = leases[leaseId]
            ?: return LeaseOperationResult(false, errorCode = "LEASE_NOT_FOUND", message = "Lease $leaseId not found.")
        if (!isOperatorAdmin && (actorSubsystem.isNullOrBlank() || existing.holderSubsystem != actorSubsystem)) {
            return LeaseOperationResult(
                false,
                errorCode = "UNAUTHORIZED_LEASE_RELEASE",
                message = "Actor \"${actorSubsystem ?: "anonymous"}\" does not own lease $leaseId (holder=${existing.holderSubsystem})."
            )
        }
        if (existing.state != "active") {
            return LeaseOperationResult(
                false,
                lease = existing,
                errorCode = "LEASE_NOT_ACTIVE",
                message = "Lease $leaseId is already in state \"${existing.state}\" and cannot be released."
            )
        }
        val released = existing.copy(state = "released")
        leases[leaseId] = released
        val promoted = promoteNextQueued(existing.resourceKey)
        persistToDisk()
        return LeaseOperationResult(true, lease = released, promotedLease = promoted, message = "Lease released.")
    }

    /**
     * Convenience wrapper for authorized operator releases.
     */
    @Synchronized
    fun releaseLease(leaseId: String): Pair<ResourceLease?, ResourceLease?> {
        val res = releaseLeaseAuthorized(leaseId, actorSubsystem = null, isOperatorAdmin = true)
        return res.lease to res.promotedLease
    }

    /**
     * Renews an active lease ONLY if it is active (never expired/revoked/yielded),
     * not quarantined in a hardware fence, and the caller is the owning subsystem or operator admin.
     */
    @Synchronized
    fun renewLeaseAuthorized(
        leaseId: String,
        actorSubsystem: String?,
        ttlSeconds: Int = 30,
        isOperatorAdmin: Boolean = false
    ): LeaseOperationResult {
        sweepExpired()
        val existing = leases[leaseId]
            ?: return LeaseOperationResult(false, errorCode = "LEASE_NOT_FOUND", message = "Lease $leaseId not found.")
        if (!isOperatorAdmin && (actorSubsystem.isNullOrBlank() || existing.holderSubsystem != actorSubsystem)) {
            return LeaseOperationResult(
                false,
                errorCode = "UNAUTHORIZED_LEASE_RENEWAL",
                message = "Actor \"${actorSubsystem ?: "anonymous"}\" is not authorized to renew lease $leaseId."
            )
        }
        if (existing.state != "active") {
            return LeaseOperationResult(
                false,
                lease = existing,
                errorCode = "LEASE_NOT_ACTIVE",
                message = "Lease $leaseId is in state \"${existing.state}\" and cannot be renewed."
            )
        }
        if (isResourceFenced(existing.resourceKey)) {
            return LeaseOperationResult(
                false,
                lease = existing,
                errorCode = "RESOURCE_FENCED_CONFLICT",
                message = "Resource ${existing.resourceKey} is in split-brain fence quarantine and cannot be renewed."
            )
        }
        val safeTtl = ttlSeconds.coerceIn(1, 3600)
        val renewed = existing.copy(expiresAtMs = clockMs() + safeTtl * 1000L)
        leases[leaseId] = renewed
        persistToDisk()
        return LeaseOperationResult(true, lease = renewed, message = "Lease renewed for ${safeTtl}s.")
    }

    @Synchronized
    fun cancelQueueEntry(queueId: String): WaitQueueEntry? {
        sweepExpired()
        val entry = waitQueue[queueId] ?: return null
        if (entry.state == "waiting") {
            entry.state = "cancelled"
            persistToDisk()
        }
        return entry
    }

    @Synchronized
    fun revokeSubsystemLeases(subsystem: String): List<ResourceLease> {
        sweepExpired()
        val affected = linkedSetOf<String>()
        var mutated = false
        for ((id, lease) in leases.entries.map { it.key to it.value }) {
            if (lease.holderSubsystem == subsystem && lease.state == "active") {
                leases[id] = lease.copy(state = "revoked")
                affected.add(lease.resourceKey)
                mutated = true
            }
        }
        val promoted = mutableListOf<ResourceLease>()
        for (resKey in affected) {
            promoteNextQueued(resKey)?.let {
                promoted.add(it)
                mutated = true
            }
        }
        if (mutated) persistToDisk()
        return promoted
    }

    private fun effectivePriority(entry: WaitQueueEntry, nowMs: Long): Int {
        val waitedSec = ((nowMs - entry.enqueuedAtMs).coerceAtLeast(0L)) / 1000L
        val agingBoost = (waitedSec / 30L).toInt() * 5
        return (entry.priority + agingBoost).coerceAtMost(100)
    }

    private fun waitingForResource(resourceKey: String): List<WaitQueueEntry> {
        val now = clockMs()
        return waitQueue.values
            .filter { it.resourceKey == resourceKey && it.state == "waiting" }
            .sortedWith(
                compareByDescending<WaitQueueEntry> { effectivePriority(it, now) }
                    .thenBy { it.enqueuedAtMs }
            )
    }

    @Synchronized
    fun initiateHandoff(
        leaseId: String,
        toSubsystem: String,
        toNodeId: String = localNodeId,
        reason: String = "Cooperative Android resource handoff"
    ): HandoffRecord? {
        sweepExpired()
        val lease = leases[leaseId] ?: return null
        if (lease.state != "active") return null
        val rec = HandoffRecord(
            handoffId = "hoff.and.${UUID.randomUUID().toString().substring(0, 8)}",
            resourceKey = lease.resourceKey,
            sourceLeaseId = lease.leaseId,
            fromSubsystem = lease.holderSubsystem,
            toSubsystem = toSubsystem.trim(),
            toNodeId = toNodeId.ifBlank { localNodeId },
            reason = reason,
            status = "pending_drain",
            initiatedAtMs = clockMs()
        )
        handoffs[rec.handoffId] = rec
        persistToDisk()
        return rec
    }

    @Synchronized
    fun completeHandoff(handoffId: String, drainConfirmed: Boolean): Pair<HandoffRecord?, ResourceLease?> {
        sweepExpired()
        val rec = handoffs[handoffId] ?: return null to null
        if (rec.status != "pending_drain") return rec to null
        val now = clockMs()
        if (!drainConfirmed) {
            rec.status = "cancelled"
            rec.completedAtMs = now
            persistToDisk()
            return rec to null
        }
        val source = leases[rec.sourceLeaseId]
        if (source == null || source.state != "active") {
            rec.status = "failed"
            rec.completedAtMs = now
            persistToDisk()
            return rec to null
        }
        leases[source.leaseId] = source.copy(state = "released")
        val newLease = ResourceLease(
            leaseId = "lease.and.${UUID.randomUUID().toString().substring(0, 8)}",
            resourceKey = source.resourceKey,
            holderSubsystem = rec.toSubsystem,
            holderNodeId = rec.toNodeId,
            mode = source.mode,
            priority = source.priority,
            state = "active",
            acquiredAtMs = now,
            expiresAtMs = source.expiresAtMs,
            purpose = "${source.purpose} (handoff from ${source.holderSubsystem})"
        )
        leases[newLease.leaseId] = newLease
        rec.status = "completed"
        rec.completedAtMs = now
        rec.newLeaseId = newLease.leaseId
        persistToDisk()
        return rec to newLease
    }

    @Synchronized
    fun scheduleReservation(
        resourceKey: String,
        requesterSubsystem: String,
        startsAtMs: Long,
        endsAtMs: Long,
        priority: Int = 50,
        purpose: String = "Scheduled reservation",
        holderNodeId: String = localNodeId
    ): ReservationRecord? {
        sweepExpired()
        if (endsAtMs <= startsAtMs || endsAtMs <= clockMs()) return null
        val conflict = reservations.values.any {
            it.resourceKey == resourceKey &&
                (it.status == "scheduled" || it.status == "active") &&
                it.startsAtMs < endsAtMs &&
                it.endsAtMs > startsAtMs
        }
        if (conflict) return null
        val rec = ReservationRecord(
            reservationId = "resv.and.${UUID.randomUUID().toString().substring(0, 8)}",
            resourceKey = resourceKey.trim(),
            requesterSubsystem = requesterSubsystem.trim(),
            holderNodeId = holderNodeId.ifBlank { localNodeId },
            priority = priority.coerceIn(0, 100),
            purpose = purpose,
            startsAtMs = startsAtMs,
            endsAtMs = endsAtMs,
            status = "scheduled"
        )
        reservations[rec.reservationId] = rec
        persistToDisk()
        return rec
    }

    private fun promoteNextQueued(resourceKey: String): ResourceLease? {
        if (isResourceFenced(resourceKey)) return null
        val fedOwner = federationOwnership[resourceKey]
        if (fedOwner != null && fedOwner.authoritativeNodeId != localNodeId && fedOwner.expiresAtMs > clockMs()) {
            return null
        }
        val active = leases.values.filter { it.resourceKey == resourceKey && it.state == "active" }
        if (active.isNotEmpty()) return null
        val next = waitingForResource(resourceKey).firstOrNull() ?: return null
        val now = clockMs()
        next.state = "promoted"
        val lease = ResourceLease(
            leaseId = "lease.and.${UUID.randomUUID().toString().substring(0, 8)}",
            resourceKey = resourceKey,
            holderSubsystem = next.requesterSubsystem,
            holderNodeId = next.holderNodeId,
            mode = "exclusive",
            priority = next.priority,
            state = "active",
            acquiredAtMs = now,
            expiresAtMs = now + next.ttlSeconds * 1000L,
            purpose = next.purpose
        )
        leases[lease.leaseId] = lease
        return lease
    }

    /**
     * Authoritative cross-node arbitration reconciliation using the EXACT canonical
     * precedence rule shared with SoSC TypeScript Core (`compareLeasePrecedence`):
     *  1. Higher `priority` wins.
     *  2. Earlier `acquiredAt` timestamp wins.
     *  3. Lexicographically smaller `holderNodeId` wins.
     *  4. Identical `leaseId` is treated as the same ownership record.
     *  5. Expired, revoked, or yielded leases cannot retain ownership.
     *
     * MUST only be called after cryptographic Ed25519 + enrolled-peer verification succeeds.
     */
    @Synchronized
    fun reconcileRemoteLeasesDetailed(
        localNodeId: String,
        remoteNodeId: String,
        remoteActiveLeases: JSONArray
    ): ReconciliationOutcome {
        sweepExpired()
        val now = clockMs()
        val yieldedLeaseIds = mutableListOf<String>()
        val splitBrainResources = linkedSetOf<String>()
        var mutated = false

        for (i in 0 until remoteActiveLeases.length()) {
            val remote = remoteActiveLeases.optJSONObject(i) ?: continue
            val resKey = remote.optString("resourceKey", "").trim()
            if (resKey.isEmpty()) continue

            // Expired, revoked, or yielded remote leases cannot claim ownership
            val remoteState = remote.optString("state", "active")
            if (remoteState != "active") continue
            val remoteExpiresAtMs = AndroidPeerTrustStore.parseIsoTimestampMs(remote.optString("expiresAt"))
            if (remoteExpiresAtMs != null && remoteExpiresAtMs <= now) continue

            val remoteLeaseId = remote.optString("leaseId", "")
            val remoteMode = remote.optString("mode", "exclusive")
            val remotePriority = remote.optInt("priority", 50)
            val remoteAcquiredAt = remote.optString("acquiredAt", "")
            val remoteAcquiredAtMs = AndroidPeerTrustStore.parseIsoTimestampMs(remoteAcquiredAt) ?: now
            val remoteHolderNodeId = remote.optString("holderNodeId", "").ifBlank { remoteNodeId }

            val conflictingLocals = leases.entries
                .map { it.key to it.value }
                .filter { (_, localLease) ->
                    localLease.resourceKey == resKey &&
                        localLease.state == "active" &&
                        !(remoteLeaseId.isNotEmpty() && localLease.leaseId == remoteLeaseId) &&
                        (localLease.mode == "exclusive" || remoteMode == "exclusive")
                }

            if (conflictingLocals.isEmpty() && remoteMode == "exclusive") {
                // Record verified remote ownership so local subsystems do not blindly acquire during active remote lease
                federationOwnership[resKey] = FederationOwnershipRecord(
                    resourceKey = resKey,
                    authoritativeNodeId = remoteHolderNodeId,
                    authoritativeLeaseId = remoteLeaseId.ifBlank { "remote.$remoteNodeId" },
                    mode = remoteMode,
                    priority = remotePriority,
                    acquiredAtMs = remoteAcquiredAtMs,
                    expiresAtMs = remoteExpiresAtMs ?: (now + 60_000L),
                    verifiedAtMs = now,
                    splitBrainDetected = false,
                    fencedLocalLeaseId = null,
                    fenceAcknowledged = true
                )
                mutated = true
                continue
            }

            for ((id, localLease) in conflictingLocals) {
                splitBrainResources.add(resKey)
                val cmp = compareLeasePrecedence(
                    PrecedenceKey(
                        priority = localLease.priority,
                        acquiredAtIso = localLease.acquiredAtIso(),
                        holderNodeId = localLease.holderNodeId.ifBlank { localNodeId }
                    ),
                    PrecedenceKey(
                        priority = remotePriority,
                        acquiredAtIso = remoteAcquiredAt,
                        holderNodeId = remoteHolderNodeId
                    )
                )

                if (cmp < 0) {
                    // Remote peer wins deterministically: yield local lease & enforce hardware fence quarantine
                    leases[id] = localLease.copy(state = "yielded_remote_conflict")
                    yieldedLeaseIds.add(id)
                    federationOwnership[resKey] = FederationOwnershipRecord(
                        resourceKey = resKey,
                        authoritativeNodeId = remoteHolderNodeId,
                        authoritativeLeaseId = remoteLeaseId.ifBlank { "remote.$remoteNodeId" },
                        mode = remoteMode,
                        priority = remotePriority,
                        acquiredAtMs = remoteAcquiredAtMs,
                        expiresAtMs = remoteExpiresAtMs ?: (now + 60_000L),
                        verifiedAtMs = now,
                        splitBrainDetected = true,
                        fencedLocalLeaseId = localLease.leaseId,
                        fenceAcknowledged = false
                    )
                    mutated = true
                } else {
                    // Local node wins deterministically; record split-brain detection transparently
                    federationOwnership[resKey] = FederationOwnershipRecord(
                        resourceKey = resKey,
                        authoritativeNodeId = localLease.holderNodeId.ifBlank { localNodeId },
                        authoritativeLeaseId = localLease.leaseId,
                        mode = localLease.mode,
                        priority = localLease.priority,
                        acquiredAtMs = localLease.acquiredAtMs,
                        expiresAtMs = localLease.expiresAtMs,
                        verifiedAtMs = now,
                        splitBrainDetected = true,
                        fencedLocalLeaseId = null,
                        fenceAcknowledged = true
                    )
                    mutated = true
                }
            }
        }

        if (mutated) {
            persistToDisk()
        }
        return ReconciliationOutcome(yieldedLeaseIds, splitBrainResources.toList())
    }

    @Synchronized
    fun reconcileRemoteLeases(
        localNodeId: String,
        remoteNodeId: String,
        remoteActiveLeases: JSONArray
    ): List<String> {
        return reconcileRemoteLeasesDetailed(localNodeId, remoteNodeId, remoteActiveLeases).yieldedLeaseIds
    }

    @Synchronized
    fun getActiveLeasesJson(): JSONArray {
        sweepExpired()
        val arr = JSONArray()
        leases.values.filter { it.state == "active" }.forEach { arr.put(it.toJson()) }
        return arr
    }

    @Synchronized
    fun getContendedResourcesJson(): JSONArray {
        sweepExpired()
        val contended = linkedSetOf<String>()
        waitQueue.values.filter { it.state == "waiting" }.forEach { contended.add(it.resourceKey) }
        federationOwnership.values.filter { !it.fenceAcknowledged || it.splitBrainDetected }.forEach {
            contended.add(it.resourceKey)
        }
        return JSONArray(contended.toList())
    }

    @Synchronized
    fun exportStateJson(): JSONObject {
        sweepExpired()
        val policiesArr = JSONArray()
        policies.values.forEach { policiesArr.put(it.toJson()) }
        val leasesArr = JSONArray()
        leases.values.forEach { leasesArr.put(it.toJson()) }
        val queueArr = JSONArray()
        waitQueue.values.forEach { queueArr.put(it.toJson()) }
        val fedArr = JSONArray()
        federationOwnership.values.forEach { fedArr.put(it.toJson()) }

        return JSONObject()
            .put("policies", policiesArr)
            .put("leases", leasesArr)
            .put("waitQueue", queueArr)
            .put("federationOwnership", fedArr)
    }

    private fun hydrateFromDisk() {
        val file = storageFile ?: return
        val backup = File(file.parentFile, "${file.name}.bak")
        val loadedRoot = readValidJsonObject(file) ?: readValidJsonObject(backup) ?: return

        loadedRoot.optJSONArray("policies")?.let { arr ->
            for (i in 0 until arr.length()) {
                val pol = ResourcePolicy.fromJson(arr.getJSONObject(i))
                policies[pol.resourceKey] = pol
            }
        }
        loadedRoot.optJSONArray("leases")?.let { arr ->
            for (i in 0 until arr.length()) {
                val lease = ResourceLease.fromJson(arr.getJSONObject(i), localNodeId)
                leases[lease.leaseId] = lease
            }
        }
        loadedRoot.optJSONArray("waitQueue")?.let { arr ->
            for (i in 0 until arr.length()) {
                val entry = WaitQueueEntry.fromJson(arr.getJSONObject(i), localNodeId)
                waitQueue[entry.queueId] = entry
            }
        }
        loadedRoot.optJSONArray("federationOwnership")?.let { arr ->
            for (i in 0 until arr.length()) {
                val rec = FederationOwnershipRecord.fromJson(arr.getJSONObject(i))
                federationOwnership[rec.resourceKey] = rec
            }
        }
    }

    private fun readValidJsonObject(file: File): JSONObject? {
        if (!file.exists() || !file.isFile) return null
        return try {
            JSONObject(file.readText(Charsets.UTF_8))
        } catch (_: Exception) {
            null
        }
    }

    private fun persistToDisk() {
        val file = storageFile ?: return
        val policiesArr = JSONArray()
        policies.values.forEach { policiesArr.put(it.toJson()) }
        val leasesArr = JSONArray()
        leases.values.forEach { leasesArr.put(it.toJson()) }
        val queueArr = JSONArray()
        waitQueue.values.forEach { queueArr.put(it.toJson()) }
        val fedArr = JSONArray()
        federationOwnership.values.forEach { fedArr.put(it.toJson()) }

        val snapshot = JSONObject()
            .put("version", 2)
            .put("updatedAt", Instant.ofEpochMilli(clockMs()).toString())
            .put("policies", policiesArr)
            .put("leases", leasesArr)
            .put("waitQueue", queueArr)
            .put("federationOwnership", fedArr)

        val serialized = snapshot.toString(2)
        // Preserve previous valid state in .bak before atomic replacement to survive interrupted writes
        if (file.exists() && readValidJsonObject(file) != null) {
            val bak = File(file.parentFile, "${file.name}.bak")
            AndroidPeerTrustStore.writeAtomically(bak, file.readText(Charsets.UTF_8), ownerOnly = true)
        }
        AndroidPeerTrustStore.writeAtomically(file, serialized, ownerOnly = true)
    }

    companion object {
        /**
         * Canonical UDCA v1.1 Cross-Node Lease Precedence Specification
         * (byte-for-byte identical to `src/core/udca/coordination.ts::compareLeasePrecedence`):
         *
         * Returns > 0 if [a] wins, < 0 if [b] wins, 0 if identical.
         *  1. Higher `priority` wins (`a.priority - b.priority`).
         *  2. Earlier `acquiredAt` timestamp wins (`tB - tA`, positive means `a` wins).
         *  3. Lexicographically smaller `holderNodeId` wins (`a.holderNodeId < b.holderNodeId ? 1 : -1`).
         */
        fun compareLeasePrecedence(a: PrecedenceKey, b: PrecedenceKey): Int {
            if (a.priority != b.priority) {
                return a.priority - b.priority
            }
            val tA = AndroidPeerTrustStore.parseIsoTimestampMs(a.acquiredAtIso)
            val tB = AndroidPeerTrustStore.parseIsoTimestampMs(b.acquiredAtIso)
            if (tA != null && tB != null && tA != tB) {
                return if (tA < tB) 1 else -1
            }
            val cmpId = a.holderNodeId.compareTo(b.holderNodeId)
            if (cmpId != 0) {
                return if (cmpId < 0) 1 else -1
            }
            return 0
        }
    }
}
