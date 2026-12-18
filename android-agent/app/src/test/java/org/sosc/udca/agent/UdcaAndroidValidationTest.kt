package org.sosc.udca.agent

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.time.Instant
import java.util.concurrent.atomic.AtomicLong

/**
 * JVM unit validation suite executed by `gradle testDebugUnitTest` in CI and local Android builds.
 * Validates:
 *  - Stage 5 unified hardware arbitration (shared, serialized priority wait queue, exclusive_reject, TTL recovery)
 *  - Stage 6 security hardening (Ed25519 verification, enrolled peer trust store, anti-replay, Bearer auth, ownership checks)
 *  - Stage 6 durable persistence (process restart, expired-lease recovery on reboot, interrupted write .bak fallback)
 *  - Stage 6 cross-node canonical precedence (priority -> acquiredAt -> holderNodeId) & split-brain hardware fencing
 */
class UdcaAndroidValidationTest {

    private fun fakeHardwareReport(): AndroidHardwareReport {
        val raw = JSONObject()
            .put("device", JSONObject().put("manufacturer", "TestOEM").put("model", "UnitTest").put("lanIpv4", JSONArray(listOf("127.0.0.1"))))
            .put("sensorCount", 2)
        return AndroidHardwareReport(
            advertisedUdcaInterfaces = listOf("wifi", "usb_host"),
            capabilityIds = listOf("cap.android.wifi", "cap.android.usb_host"),
            freeMemoryMb = 2048,
            totalMemoryMb = 4096,
            memoryUtilizationPct = 50.0,
            uptimeSeconds = 120,
            batteryPct = 85,
            rawJson = raw
        )
    }

    @Test
    fun canonicalJsonSortsKeysDeterministically() {
        val a = JSONObject().put("z", 1).put("a", JSONObject().put("d", true).put("b", "x"))
        val b = JSONObject().put("a", JSONObject().put("b", "x").put("d", true)).put("z", 1)
        assertEquals(NodeIdentityManager.canonicalizeJson(a), NodeIdentityManager.canonicalizeJson(b))
        assertEquals("""{"a":{"b":"x","d":true},"z":1}""", NodeIdentityManager.canonicalizeJson(a))
    }

    @Test
    fun ed25519IdentityPersistsAcrossRestartsAndDetectsTampering() {
        val dir = Files.createTempDirectory("sosc-and-id-").toFile()
        try {
            val keyFile = File(dir, "id.json")
            val id1 = NodeIdentityManager(keyFile, "Test Node 1") { "arm64" }
            val id2 = NodeIdentityManager(keyFile, "Test Node 1") { "arm64" }
            assertEquals(id1.nodeId, id2.nodeId)
            assertEquals(id1.publicKeyPem, id2.publicKeyPem)

            val manifest = id1.buildSignedManifest(fakeHardwareReport())
            assertTrue(NodeIdentityManager.verifySignedEnvelope(manifest).valid)

            // Tampering with payload MUST fail verification
            val tampered = JSONObject(manifest.toString())
            tampered.getJSONObject("payload").put("displayName", "Spoofed Node")
            assertFalse(NodeIdentityManager.verifySignedEnvelope(tampered).valid)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun unauthenticatedAndReplayedFederationSnapshotsAreRejectedFailClosed() {
        val dir = Files.createTempDirectory("sosc-and-sec-").toFile()
        try {
            val localId = NodeIdentityManager(File(dir, "local_id.json"), "Local Android") { "arm64" }
            val peerId = NodeIdentityManager(File(dir, "peer_id.json"), "Peer Node") { "arm64" }
            val rogueId = NodeIdentityManager(File(dir, "rogue_id.json"), "Rogue LAN Node") { "arm64" }

            val trustStore = AndroidPeerTrustStore(File(dir, "peers.json"), File(dir, "token"))
            val arb = AndroidResourceArbitrator(localId.nodeId, File(dir, "arb.json"))
            val localLease = arb.requestLease("usb.host.otg", "subsys.usb", priority = 50, ttlSeconds = 120)
            assertTrue(localLease.granted)

            // Rogue (unenrolled) peer sends a valid Ed25519-signed snapshot with priority=99
            val rogueLeases = JSONArray().put(
                JSONObject()
                    .put("leaseId", "lease.rogue.1")
                    .put("resourceKey", "usb.host.otg")
                    .put("holderNodeId", rogueId.nodeId)
                    .put("mode", "exclusive")
                    .put("priority", 99)
                    .put("acquiredAt", Instant.now().toString())
                    .put("expiresAt", Instant.now().plusSeconds(120).toString())
            )
            val rogueSnap = rogueId.buildSignedStateSnapshot(fakeHardwareReport(), rogueLeases)
            val rogueCheck = trustStore.verifyEnrolledPeerStateSnapshot(rogueSnap, localId.nodeId)
            assertFalse(rogueCheck.accepted)
            assertEquals("PEER_NOT_ENROLLED", rogueCheck.errorCode)
            // Local lease MUST remain intact
            assertEquals(1, arb.getActiveLeasesJson().length())

            // Enroll trusted peer via verified Ed25519 manifest
            val peerManifest = peerId.buildSignedManifest(fakeHardwareReport())
            val enrolled = trustStore.enrollVerifiedPeer(peerManifest, localId.nodeId)
            assertEquals(peerId.nodeId, enrolled.nodeId)

            // Valid enrolled snapshot accepted once
            val snap1 = peerId.buildSignedStateSnapshot(fakeHardwareReport(), JSONArray())
            val ok1 = trustStore.verifyEnrolledPeerStateSnapshot(snap1, localId.nodeId)
            assertTrue(ok1.accepted)

            // Replaying exact same snapshot MUST be rejected
            val replay = trustStore.verifyEnrolledPeerStateSnapshot(snap1, localId.nodeId)
            assertFalse(replay.accepted)
            assertEquals("REPLAY_REJECTED", replay.errorCode)

            // Tampering with enrolled peer's next snapshot MUST be rejected
            val snap2 = peerId.buildSignedStateSnapshot(fakeHardwareReport(), JSONArray())
            snap2.getJSONObject("payload").put("health", "overloaded")
            val tampered = trustStore.verifyEnrolledPeerStateSnapshot(snap2, localId.nodeId)
            assertFalse(tampered.accepted)
            assertEquals("INVALID_SIGNATURE", tampered.errorCode)

            // Bearer token verification rejects invalid/missing tokens
            assertFalse(trustStore.verifyBearerToken(null))
            assertFalse(trustStore.verifyBearerToken("Bearer wrong-token"))
            assertTrue(trustStore.verifyBearerToken("Bearer ${trustStore.localAgentToken}"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun unauthorizedLeaseReleaseAndRenewalAreRejectedAndExpiredCannotRenew() {
        val now = AtomicLong(1_700_000_000_000L)
        val arb = AndroidResourceArbitrator("udca:node:local", null) { now.get() }

        val granted = arb.requestLease("usb.host.otg", "subsys.owner", priority = 60, ttlSeconds = 30)
        assertTrue(granted.granted)
        val leaseId = granted.lease!!.leaseId

        // Unauthorized subsystem cannot release or renew
        val badRelease = arb.releaseLeaseAuthorized(leaseId, actorSubsystem = "subsys.attacker", isOperatorAdmin = false)
        assertFalse(badRelease.allowed)
        assertEquals("UNAUTHORIZED_LEASE_RELEASE", badRelease.errorCode)

        val badRenew = arb.renewLeaseAuthorized(leaseId, actorSubsystem = "subsys.attacker", ttlSeconds = 60, isOperatorAdmin = false)
        assertFalse(badRenew.allowed)
        assertEquals("UNAUTHORIZED_LEASE_RENEWAL", badRenew.errorCode)

        // Authorized owner CAN renew while active
        val okRenew = arb.renewLeaseAuthorized(leaseId, actorSubsystem = "subsys.owner", ttlSeconds = 40, isOperatorAdmin = false)
        assertTrue(okRenew.allowed)

        // Once expired, even the owner CANNOT renew
        now.addAndGet(45_000L)
        val expiredRenew = arb.renewLeaseAuthorized(leaseId, actorSubsystem = "subsys.owner", ttlSeconds = 40, isOperatorAdmin = false)
        assertFalse(expiredRenew.allowed)
        assertEquals("LEASE_NOT_ACTIVE", expiredRenew.errorCode)
    }

    @Test
    fun durablePersistenceSurvivesRestartExpiredRecoveryAndCorruptedWriteFallback() {
        val dir = Files.createTempDirectory("sosc-and-persist-").toFile()
        val stateFile = File(dir, "udca_arbitration_state.json")
        val now = AtomicLong(1_700_000_000_000L)
        try {
            // Session 1: configure policy, acquire active lease, enqueue higher-priority waiter
            val arb1 = AndroidResourceArbitrator("udca:node:and1", stateFile) { now.get() }
            arb1.setPolicy("usb.custom.bus", AndroidResourceArbitrator.AccessPolicy.SERIALIZED, 1, 120)
            val l1 = arb1.requestLease("usb.custom.bus", "subsys.a", priority = 50, ttlSeconds = 20)
            assertTrue(l1.granted)
            val q1 = arb1.requestLease("usb.custom.bus", "subsys.b", priority = 80, ttlSeconds = 60, waitTimeoutSeconds = 120)
            assertEquals("queued", q1.outcome)

            // Session 2: cold restart before expiry preserves exact active lease & policy
            val arb2 = AndroidResourceArbitrator("udca:node:and1", stateFile) { now.get() }
            assertEquals(AndroidResourceArbitrator.AccessPolicy.SERIALIZED, arb2.getPolicy("usb.custom.bus").policy)
            assertEquals(1, arb2.getActiveLeasesJson().length())
            assertEquals("subsys.a", arb2.getActiveLeasesJson().getJSONObject(0).getString("holderSystemId"))

            // Simulate interrupted write corruption on primary file -> .bak fallback recovers state!
            stateFile.writeText("{truncated-corrupt-json", Charsets.UTF_8)
            val arbBak = AndroidResourceArbitrator("udca:node:and1", stateFile) { now.get() }
            assertEquals(1, arbBak.getActiveLeasesJson().length())

            // Session 3: advance clock past l1's TTL while process was dead -> restart expires l1 and promotes subsys.b!
            arb2.setPolicy("usb.custom.bus", AndroidResourceArbitrator.AccessPolicy.SERIALIZED, 1, 120) // refresh valid primary
            now.addAndGet(25_000L)
            val arb3 = AndroidResourceArbitrator("udca:node:and1", stateFile) { now.get() }
            val activeAfterReboot = arb3.getActiveLeasesJson()
            assertEquals(1, activeAfterReboot.length())
            assertEquals("subsys.b", activeAfterReboot.getJSONObject(0).getString("holderSystemId"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun canonicalCrossNodePrecedenceAndSplitBrainFencingMatchTypeScriptCore() {
        val now = AtomicLong(1_700_000_000_000L)
        val tEarly = Instant.ofEpochMilli(now.get()).toString()
        val tLate = Instant.ofEpochMilli(now.get() + 5_000L).toString()

        // 1. Priority wins over timestamp & nodeId
        assertTrue(
            AndroidResourceArbitrator.compareLeasePrecedence(
                AndroidResourceArbitrator.PrecedenceKey(80, tLate, "udca:node:zzzz"),
                AndroidResourceArbitrator.PrecedenceKey(60, tEarly, "udca:node:aaaa")
            ) > 0
        )
        // 2. Equal priority -> earlier acquiredAt wins
        assertTrue(
            AndroidResourceArbitrator.compareLeasePrecedence(
                AndroidResourceArbitrator.PrecedenceKey(70, tEarly, "udca:node:zzzz"),
                AndroidResourceArbitrator.PrecedenceKey(70, tLate, "udca:node:aaaa")
            ) > 0
        )
        // 3. Equal priority & equal acquiredAt -> lexicographically smaller nodeId wins
        assertTrue(
            AndroidResourceArbitrator.compareLeasePrecedence(
                AndroidResourceArbitrator.PrecedenceKey(70, tEarly, "udca:node:aaaa"),
                AndroidResourceArbitrator.PrecedenceKey(70, tEarly, "udca:node:bbbb")
            ) > 0
        )

        // 4. Simultaneous dual-claim across Node A and Node B in opposite arrival orders converges to same single owner + fences loser
        val nodeA = AndroidResourceArbitrator("udca:node:aaaa", null) { now.get() }
        val nodeB = AndroidResourceArbitrator("udca:node:bbbb", null) { now.get() }

        // Node A acquires at tEarly (p=70), Node B acquires at tLate (p=70)
        val leaseA = nodeA.requestLease("usb.host.otg", "subsys.a", priority = 70, ttlSeconds = 60, holderNodeId = "udca:node:aaaa")
        now.addAndGet(5_000L)
        val leaseB = nodeB.requestLease("usb.host.otg", "subsys.b", priority = 70, ttlSeconds = 60, holderNodeId = "udca:node:bbbb")
        assertTrue(leaseA.granted && leaseB.granted)

        // Reconcile both directions
        val outA = nodeA.reconcileRemoteLeasesDetailed("udca:node:aaaa", "udca:node:bbbb", nodeB.getActiveLeasesJson())
        val outB = nodeB.reconcileRemoteLeasesDetailed("udca:node:bbbb", "udca:node:aaaa", nodeA.getActiveLeasesJson())

        // Node A (earlier acquiredAt) retains ownership; Node B yields & enters fail-safe hardware fence
        assertTrue(outA.yieldedLeaseIds.isEmpty())
        assertEquals(listOf(leaseB.lease!!.leaseId), outB.yieldedLeaseIds)
        assertEquals(listOf("usb.host.otg"), outB.splitBrainResources)
        assertEquals(1, nodeA.getActiveLeasesJson().length())
        assertEquals(0, nodeB.getActiveLeasesJson().length())

        // Node B MUST fail safe (reject new local exclusive access) until hardware fence is acknowledged
        assertTrue(nodeB.isResourceFenced("usb.host.otg"))
        val blocked = nodeB.requestLease("usb.host.otg", "subsys.b2", priority = 99, ttlSeconds = 30)
        assertFalse(blocked.granted)
        assertEquals("rejected", blocked.outcome)

        // Once hardware fence is acknowledged AND Node A's remote lease expires, Node B can safely acquire
        assertTrue(nodeB.acknowledgeHardwareFence("usb.host.otg", leaseB.lease!!.leaseId))
        assertFalse(nodeB.isResourceFenced("usb.host.otg"))
        now.addAndGet(70_000L)
        val resumed = nodeB.requestLease("usb.host.otg", "subsys.b2", priority = 50, ttlSeconds = 30)
        assertTrue(resumed.granted)
    }

    @Test
    fun expiredRemoteLeaseCannotDisplaceActiveLocalLease() {
        val now = AtomicLong(1_700_000_000_000L)
        val arb = AndroidResourceArbitrator("udca:node:local", null) { now.get() }
        val local = arb.requestLease("usb.host.otg", "subsys.local", priority = 50, ttlSeconds = 60)
        assertTrue(local.granted)

        val expiredRemote = JSONArray().put(
            JSONObject()
                .put("leaseId", "lease.expired.99")
                .put("resourceKey", "usb.host.otg")
                .put("holderNodeId", "udca:node:aaaa")
                .put("mode", "exclusive")
                .put("priority", 100)
                .put("acquiredAt", Instant.ofEpochMilli(now.get() - 90_000L).toString())
                .put("expiresAt", Instant.ofEpochMilli(now.get() - 10_000L).toString())
        )
        val yielded = arb.reconcileRemoteLeases("udca:node:local", "udca:node:aaaa", expiredRemote)
        assertTrue(yielded.isEmpty())
        assertEquals(1, arb.getActiveLeasesJson().length())
    }
}
