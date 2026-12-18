package org.sosc.udca.agent

import org.json.JSONArray
import org.json.JSONObject
import java.time.Instant
import java.util.UUID

/**
 * Stage 5 Unified Resource Coordination Arbitrator for Android Hardware Interfaces.
 *
 * Explicitly defines per-interface access policies:
 *  - SHARED: concurrent holders up to maxSharedHolders (e.g., read-only sensor array, GPS)
 *  - SERIALIZED: exclusive active holder with priority-ordered wait queue, wait timeouts,
 *    and automatic promotion on lease release or TTL expiry (e.g., USB OTG interface, BLE GATT)
 *  - EXCLUSIVE_REJECT: strict single-holder with immediate rejection on conflict (e.g., camera lock)
 */
class AndroidResourceArbitrator(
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
    }

    data class ResourceLease(
        val leaseId: String,
        val resourceKey: String,
        val holderSubsystem: String,
        val mode: String,
        val priority: Int,
        val state: String,
        val acquiredAtMs: Long,
        val expiresAtMs: Long,
        val purpose: String
    ) {
        fun toJson(): JSONObject = JSONObject()
            .put("leaseId", leaseId)
            .put("resourceKey", resourceKey)
            .put("holderNodeId", holderSubsystem)
            .put("mode", mode)
            .put("priority", priority)
            .put("state", state)
            .put("acquiredAt", Instant.ofEpochMilli(acquiredAtMs).toString())
            .put("expiresAt", Instant.ofEpochMilli(expiresAtMs).toString())
            .put("purpose", purpose)
    }

    data class WaitQueueEntry(
        val queueId: String,
        val resourceKey: String,
        val requesterSubsystem: String,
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
            .put("requesterNodeId", requesterSubsystem)
            .put("priority", priority)
            .put("ttlSeconds", ttlSeconds)
            .put("purpose", purpose)
            .put("enqueuedAt", Instant.ofEpochMilli(enqueuedAtMs).toString())
            .put("waitExpiresAt", Instant.ofEpochMilli(waitExpiresAtMs).toString())
            .put("state", state)
    }

    data class ArbitrationResult(
        val granted: Boolean,
        val outcome: String, // "granted" | "queued" | "rejected"
        val effectivePolicy: AccessPolicy,
        val lease: ResourceLease? = null,
        val queueEntry: WaitQueueEntry? = null,
        val queuePosition: Int? = null,
        val reason: String
    ) {
        fun toJson(): JSONObject {
            val obj = JSONObject()
                .put("granted", granted)
                .put("outcome", outcome)
                .put("effectivePolicy", effectivePolicy.wireValue)
                .put("reason", reason)
            if (lease != null) obj.put("lease", lease.toJson())
            if (queueEntry != null) obj.put("queueEntry", queueEntry.toJson())
            if (queuePosition != null) obj.put("queuePosition", queuePosition)
            return obj
        }
    }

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
        return def
    }

    @Synchronized
    fun getPolicy(resourceKey: String): ResourcePolicy {
        return policies[resourceKey] ?: ResourcePolicy(resourceKey, AccessPolicy.SERIALIZED, 1, 30)
    }

    @Synchronized
    fun sweepExpired(): List<ResourceLease> {
        val now = clockMs()
        val affectedResources = linkedSetOf<String>()

        for ((id, lease) in leases.entries.toList()) {
            if (lease.state == "active" && lease.expiresAtMs <= now) {
                leases[id] = lease.copy(state = "expired")
                affectedResources.add(lease.resourceKey)
            }
        }

        for (entry in waitQueue.values) {
            if (entry.state == "waiting" && entry.waitExpiresAtMs <= now) {
                entry.state = "timed_out"
            }
        }

        val promoted = mutableListOf<ResourceLease>()
        for (resKey in affectedResources) {
            promoteNextQueued(resKey)?.let { promoted.add(it) }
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
        waitTimeoutSeconds: Int? = null
    ): ArbitrationResult {
        sweepExpired()
        val now = clockMs()
        val policy = getPolicy(resourceKey)
        val safeTtl = ttlSeconds.coerceIn(1, 3600)
        val active = leases.values.filter { it.resourceKey == resourceKey && it.state == "active" }

        if (policy.policy == AccessPolicy.SHARED) {
            if (active.size < policy.maxSharedHolders) {
                val lease = ResourceLease(
                    leaseId = "lease.and.${UUID.randomUUID().toString().substring(0, 8)}",
                    resourceKey = resourceKey,
                    holderSubsystem = holderSubsystem,
                    mode = "shared",
                    priority = priority,
                    state = "active",
                    acquiredAtMs = now,
                    expiresAtMs = now + safeTtl * 1000L,
                    purpose = purpose
                )
                leases[lease.leaseId] = lease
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
                mode = "exclusive",
                priority = priority,
                state = "active",
                acquiredAtMs = now,
                expiresAtMs = now + safeTtl * 1000L,
                purpose = purpose
            )
            leases[lease.leaseId] = lease
            return ArbitrationResult(
                granted = true,
                outcome = "granted",
                effectivePolicy = policy.policy,
                lease = lease,
                reason = "Granted exclusive lease on $resourceKey."
            )
        }

        val currentHolder = active.first()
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
            priority = priority,
            ttlSeconds = safeTtl,
            purpose = purpose,
            enqueuedAtMs = now,
            waitExpiresAtMs = now + waitSec * 1000L,
            state = "waiting"
        )
        waitQueue[entry.queueId] = entry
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

    @Synchronized
    fun releaseLease(leaseId: String): Pair<ResourceLease?, ResourceLease?> {
        sweepExpired()
        val existing = leases[leaseId] ?: return null to null
        val released = existing.copy(state = "released")
        leases[leaseId] = released
        val promoted = promoteNextQueued(existing.resourceKey)
        return released to promoted
    }

    @Synchronized
    fun revokeSubsystemLeases(subsystem: String): List<ResourceLease> {
        sweepExpired()
        val affected = linkedSetOf<String>()
        for ((id, lease) in leases.entries.toList()) {
            if (lease.holderSubsystem == subsystem && lease.state == "active") {
                leases[id] = lease.copy(state = "revoked")
                affected.add(lease.resourceKey)
            }
        }
        val promoted = mutableListOf<ResourceLease>()
        for (resKey in affected) {
            promoteNextQueued(resKey)?.let { promoted.add(it) }
        }
        return promoted
    }

    private fun waitingForResource(resourceKey: String): List<WaitQueueEntry> {
        return waitQueue.values
            .filter { it.resourceKey == resourceKey && it.state == "waiting" }
            .sortedWith(compareByDescending<WaitQueueEntry> { it.priority }.thenBy { it.enqueuedAtMs })
    }

    private fun promoteNextQueued(resourceKey: String): ResourceLease? {
        val active = leases.values.filter { it.resourceKey == resourceKey && it.state == "active" }
        if (active.isNotEmpty()) return null
        val next = waitingForResource(resourceKey).firstOrNull() ?: return null
        val now = clockMs()
        next.state = "promoted"
        val lease = ResourceLease(
            leaseId = "lease.and.${UUID.randomUUID().toString().substring(0, 8)}",
            resourceKey = resourceKey,
            holderSubsystem = next.requesterSubsystem,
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
     * Authoritative cross-node arbitration reconciliation:
     * Prevents duplicate ownership across the federation. If a verified remote peer holds an active
     * exclusive lease on the same resourceKey with higher priority (or equal priority and
     * lexicographically smaller nodeId tie-breaker), the local active exclusive lease yields.
     */
    @Synchronized
    fun reconcileRemoteLeases(
        localNodeId: String,
        remoteNodeId: String,
        remoteActiveLeases: JSONArray
    ): List<String> {
        sweepExpired()
        val yieldedLeaseIds = mutableListOf<String>()
        for (i in 0 until remoteActiveLeases.length()) {
            val remote = remoteActiveLeases.optJSONObject(i) ?: continue
            if (remote.optString("mode", "exclusive") != "exclusive") continue
            val resKey = remote.optString("resourceKey", "").trim()
            if (resKey.isEmpty()) continue
            val remotePriority = remote.optInt("priority", 50)

            for ((id, localLease) in leases.entries.toList()) {
                if (localLease.resourceKey != resKey || localLease.state != "active") continue
                if (localLease.mode != "exclusive") continue
                val remoteWins = remotePriority > localLease.priority ||
                    (remotePriority == localLease.priority && remoteNodeId < localNodeId)
                if (remoteWins) {
                    leases[id] = localLease.copy(state = "yielded_remote_conflict")
                    yieldedLeaseIds.add(id)
                }
            }
        }
        return yieldedLeaseIds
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
        val contended = waitQueue.values
            .filter { it.state == "waiting" }
            .map { it.resourceKey }
            .distinct()
        return JSONArray(contended)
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

        return JSONObject()
            .put("policies", policiesArr)
            .put("leases", leasesArr)
            .put("waitQueue", queueArr)
    }
}
