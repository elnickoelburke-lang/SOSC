package org.sosc.udca.agent

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicLong

/**
 * JVM unit tests executed by `gradle testDebugUnitTest` in CI and local Android builds.
 * Validates Stage 5 unified hardware arbitration (shared, serialized wait-queue promotion,
 * exclusive_reject, TTL recovery, permission revocation cleanup) and canonical UDCA JSON signing.
 */
class UdcaAndroidValidationTest {

    @Test
    fun canonicalJsonSortsKeysDeterministically() {
        val a = JSONObject().put("z", 1).put("a", JSONObject().put("d", true).put("b", "x"))
        val b = JSONObject().put("a", JSONObject().put("b", "x").put("d", true)).put("z", 1)
        assertEquals(NodeIdentityManager.canonicalizeJson(a), NodeIdentityManager.canonicalizeJson(b))
        assertEquals("""{"a":{"b":"x","d":true},"z":1}""", NodeIdentityManager.canonicalizeJson(a))
    }

    @Test
    fun serializedUsbInterfaceQueuesByPriorityAndAutoPromotes() {
        val now = AtomicLong(1_700_000_000_000L)
        val arb = AndroidResourceArbitrator { now.get() }

        // Subsystem A acquires USB OTG interface
        val first = arb.requestLease("usb.host.otg", "subsys.telemetry", priority = 50, ttlSeconds = 30)
        assertTrue(first.granted)
        assertEquals("granted", first.outcome)
        assertEquals(AndroidResourceArbitrator.AccessPolicy.SERIALIZED, first.effectivePolicy)

        // Subsystem B (priority 60) and Subsystem C (priority 90) request same USB interface
        val second = arb.requestLease("usb.host.otg", "subsys.backup", priority = 60, ttlSeconds = 20)
        assertFalse(second.granted)
        assertEquals("queued", second.outcome)
        assertEquals(1, second.queuePosition)

        val third = arb.requestLease("usb.host.otg", "subsys.emergency", priority = 90, ttlSeconds = 20)
        assertFalse(third.granted)
        assertEquals("queued", third.outcome)
        // Higher priority jumps to position 1
        assertEquals(1, third.queuePosition)

        // Releasing Subsystem A automatically promotes Subsystem C (priority 90)
        val (released, promoted) = arb.releaseLease(first.lease!!.leaseId)
        assertNotNull(released)
        assertEquals("released", released!!.state)
        assertNotNull(promoted)
        assertEquals("subsys.emergency", promoted!!.holderSubsystem)

        // When Subsystem C's TTL expires, sweeping automatically recovers and promotes Subsystem B
        now.addAndGet(21_000L)
        val autoPromoted = arb.sweepExpired()
        assertEquals(1, autoPromoted.size)
        assertEquals("subsys.backup", autoPromoted[0].holderSubsystem)
    }

    @Test
    fun exclusiveRejectPolicyDeniesContentionImmediately() {
        val arb = AndroidResourceArbitrator()
        val first = arb.requestLease("media.camera", "subsys.vision", priority = 50, ttlSeconds = 30)
        assertTrue(first.granted)

        val second = arb.requestLease("media.camera", "subsys.scanner", priority = 99, ttlSeconds = 30)
        assertFalse(second.granted)
        assertEquals("rejected", second.outcome)
        assertEquals(AndroidResourceArbitrator.AccessPolicy.EXCLUSIVE_REJECT, second.effectivePolicy)
    }

    @Test
    fun sharedPolicyAllowsConcurrentAccessUpToMaxHolders() {
        val arb = AndroidResourceArbitrator()
        arb.setPolicy("sensor.array", AndroidResourceArbitrator.AccessPolicy.SHARED, maxSharedHolders = 2)

        assertTrue(arb.requestLease("sensor.array", "subsys.imu1", ttlSeconds = 30).granted)
        assertTrue(arb.requestLease("sensor.array", "subsys.imu2", ttlSeconds = 30).granted)

        val third = arb.requestLease("sensor.array", "subsys.imu3", ttlSeconds = 30)
        assertFalse(third.granted)
        assertEquals("rejected", third.outcome)
    }

    @Test
    fun permissionRevocationReclaimsActiveLeasesAndPromotesNextWaitingSubsystem() {
        val arb = AndroidResourceArbitrator()
        val holder = arb.requestLease("radio.ble_gatt", "subsys.revoked", priority = 50, ttlSeconds = 60)
        assertTrue(holder.granted)

        val queued = arb.requestLease("radio.ble_gatt", "subsys.standby", priority = 50, ttlSeconds = 60)
        assertEquals("queued", queued.outcome)

        // Revoking the subsystem immediately frees the interface and promotes standby
        val promoted = arb.revokeSubsystemLeases("subsys.revoked")
        assertEquals(1, promoted.size)
        assertEquals("subsys.standby", promoted[0].holderSubsystem)

        val active: JSONArray = arb.getActiveLeasesJson()
        assertEquals(1, active.length())
        assertEquals("subsys.standby", active.getJSONObject(0).getString("holderNodeId"))
    }

    @Test
    fun crossNodeArbitrationPreventsDuplicateOwnership() {
        val arb = AndroidResourceArbitrator()
        val local = arb.requestLease("usb.host.otg", "subsys.local", priority = 60, ttlSeconds = 60)
        assertTrue(local.granted)

        // Lower-priority remote lease must NOT displace local lease
        val lowerRemote = JSONArray().put(
            JSONObject()
                .put("resourceKey", "usb.host.otg")
                .put("mode", "exclusive")
                .put("priority", 40)
        )
        val yieldedLow = arb.reconcileRemoteLeases("udca:node:bbbb", "udca:node:aaaa", lowerRemote)
        assertTrue(yieldedLow.isEmpty())
        assertEquals(1, arb.getActiveLeasesJson().length())

        // Higher-priority remote lease MUST cause local lease to yield
        val higherRemote = JSONArray().put(
            JSONObject()
                .put("resourceKey", "usb.host.otg")
                .put("mode", "exclusive")
                .put("priority", 85)
        )
        val yieldedHigh = arb.reconcileRemoteLeases("udca:node:bbbb", "udca:node:cccc", higherRemote)
        assertEquals(listOf(local.lease!!.leaseId), yieldedHigh)
        assertEquals(0, arb.getActiveLeasesJson().length())
    }
}
