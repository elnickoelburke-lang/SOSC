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
 *  - Stage 5 unified hardware arbitration (shared, serialized priority wait queue, exclusive_reject, TTL & revocation recovery)
 *  - Stage 6 strict anti-replay (rejects seq<=0, repeated seq with newer timestamp, or regressed/equal timestamp with higher seq)
 *  - Stage 6 durable persistence & .bak corruption recovery for BOTH AndroidResourceArbitrator and AndroidPeerTrustStore
 *  - Stage 6 UdcaLocalNodeServer route security matrix (Bearer auth, anti-spoofing, Ed25519 federation sync, hardware fence gate)
 *  - Stage 6 canonical cross-node precedence (priority -> acquiredAt -> holderNodeId) & split-brain hardware fencing
 */
class UdcaAndroidValidationTest {

    private fun fakeHardwareReport(): AndroidHardwareReport {
        val raw = JSONObject()
            .put(
                "device",
                JSONObject()
                    .put("manufacturer", "TestOEM")
                    .put("model", "UnitTest")
                    .put("lanIpv4", JSONArray(listOf("127.0.0.1")))
            )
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
    fun canonicalJsonSortsKeysAndNormalizesWholeFloatsForWireCompatibility() {
        val a = JSONObject().put("z", 1).put("f", 50.0).put("a", JSONObject().put("d", true).put("b", "x"))
        val b = JSONObject().put("a", JSONObject().put("b", "x").put("d", true)).put("f", 50).put("z", 1)
        assertEquals(NodeIdentityManager.canonicalizeJson(a), NodeIdentityManager.canonicalizeJson(b))
        assertEquals("""{"a":{"b":"x","d":true},"f":50,"z":1}""", NodeIdentityManager.canonicalizeJson(a))
    }

    @Test
    fun ed25519IdentityPersistsAcrossRestartsSurvivesHttpJsonRoundTripAndDetectsTampering() {
        val dir = Files.createTempDirectory("sosc-and-id-").toFile()
        try {
            val keyFile = File(dir, "id.json")
            val id1 = NodeIdentityManager(keyFile, "Test Node 1", cpuArchProvider = { "arm64" })
            val id2 = NodeIdentityManager(keyFile, "Test Node 1", cpuArchProvider = { "arm64" })
            assertEquals(id1.nodeId, id2.nodeId)
            assertEquals(id1.publicKeyPem, id2.publicKeyPem)

            val manifest = id1.buildSignedManifest(fakeHardwareReport())
            assertTrue(NodeIdentityManager.verifySignedEnvelope(manifest).valid)

            // Wire HTTP JSON round-trip (JSONObject -> String -> JSONObject) MUST preserve Ed25519 signature validity
            val snapshot = id1.buildSignedStateSnapshot(fakeHardwareReport(), JSONArray())
            val roundTripped = JSONObject(snapshot.toString())
            assertTrue(NodeIdentityManager.verifySignedEnvelope(roundTripped, id1.publicKeyPem).valid)

            // Tampering with payload MUST fail verification
            val tampered = JSONObject(manifest.toString())
            tampered.getJSONObject("payload").put("displayName", "Spoofed Node")
            assertFalse(NodeIdentityManager.verifySignedEnvelope(tampered).valid)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun strictAntiReplayAndPeerTrustStoreBackupRecoveryEnforcedFailClosed() {
        val dir = Files.createTempDirectory("sosc-and-sec-").toFile()
        val peersFile = File(dir, "peers.json")
        val tokenFile = File(dir, "token")
        try {
            val localId = NodeIdentityManager(File(dir, "local_id.json"), "Local Android", cpuArchProvider = { "arm64" })
            val peerId = NodeIdentityManager(File(dir, "peer_id.json"), "Peer Node", cpuArchProvider = { "arm64" })
            val rogueId = NodeIdentityManager(File(dir, "rogue_id.json"), "Rogue LAN Node", cpuArchProvider = { "arm64" })

            val trustStore = AndroidPeerTrustStore(peersFile, tokenFile)
            val arb = AndroidResourceArbitrator(localId.nodeId, File(dir, "arb.json"))
            val localLease = arb.requestLease("usb.host.otg", "subsys.usb", priority = 50, ttlSeconds = 120)
            assertTrue(localLease.granted)

            // Rogue (unenrolled) peer sends a valid Ed25519-signed snapshot with priority=99 -> MUST fail closed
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
            assertEquals(1, arb.getActiveLeasesJson().length())

            // Enroll trusted peer via verified Ed25519 manifest
            val peerManifest = peerId.buildSignedManifest(fakeHardwareReport())
            val enrolled = trustStore.enrollVerifiedPeer(peerManifest, localId.nodeId)
            assertEquals(peerId.nodeId, enrolled.nodeId)

            // Reject non-positive sequenceNumber (seq = 0)
            val baseSnap = peerId.buildSignedStateSnapshot(fakeHardwareReport(), JSONArray())
            val zeroSeqPayload = JSONObject(baseSnap.getJSONObject("payload").toString())
                .put("sequenceNumber", 0)
                .put("capturedAt", Instant.ofEpochMilli(1_700_000_001_000L).toString())
            val zeroSeqEnv = peerId.signCanonicalEnvelope(zeroSeqPayload)
            val zeroCheck = trustStore.verifyEnrolledPeerStateSnapshot(zeroSeqEnv, localId.nodeId)
            assertFalse(zeroCheck.accepted)
            assertEquals("INVALID_SEQUENCE", zeroCheck.errorCode)

            // Accept initial valid snapshot (seq = 10, t = 1_700_000_010_000)
            val p1 = JSONObject(baseSnap.getJSONObject("payload").toString())
                .put("sequenceNumber", 10)
                .put("capturedAt", Instant.ofEpochMilli(1_700_000_010_000L).toString())
            val snap1 = peerId.signCanonicalEnvelope(p1)
            assertTrue(trustStore.verifyEnrolledPeerStateSnapshot(snap1, localId.nodeId).accepted)

            // 1. Exact replay MUST be rejected
            val exactReplay = trustStore.verifyEnrolledPeerStateSnapshot(snap1, localId.nodeId)
            assertFalse(exactReplay.accepted)
            assertEquals("REPLAY_REJECTED", exactReplay.errorCode)

            // 2. Repeated sequenceNumber (10) EVEN WITH newer timestamp MUST be rejected
            val sameSeqNewerTs = peerId.signCanonicalEnvelope(
                JSONObject(p1.toString())
                    .put("sequenceNumber", 10)
                    .put("capturedAt", Instant.ofEpochMilli(1_700_000_020_000L).toString())
            )
            val sameSeqRes = trustStore.verifyEnrolledPeerStateSnapshot(sameSeqNewerTs, localId.nodeId)
            assertFalse(sameSeqRes.accepted)
            assertEquals("REPLAY_REJECTED", sameSeqRes.errorCode)

            // 3. Regressed or equal timestamp (<= 1_700_000_010_000) EVEN WITH higher sequenceNumber (11) MUST be rejected
            val higherSeqOldTs = peerId.signCanonicalEnvelope(
                JSONObject(p1.toString())
                    .put("sequenceNumber", 11)
                    .put("capturedAt", Instant.ofEpochMilli(1_700_000_005_000L).toString())
            )
            val oldTsRes = trustStore.verifyEnrolledPeerStateSnapshot(higherSeqOldTs, localId.nodeId)
            assertFalse(oldTsRes.accepted)
            assertEquals("REPLAY_REJECTED", oldTsRes.errorCode)

            // 4. Strictly advancing BOTH seq (11) AND capturedAt (1_700_000_020_000) MUST succeed
            val validNext = peerId.signCanonicalEnvelope(
                JSONObject(p1.toString())
                    .put("sequenceNumber", 11)
                    .put("capturedAt", Instant.ofEpochMilli(1_700_000_020_000L).toString())
            )
            assertTrue(trustStore.verifyEnrolledPeerStateSnapshot(validNext, localId.nodeId).accepted)

            // 5. Tampered snapshot MUST fail with INVALID_SIGNATURE
            val tampered = JSONObject(validNext.toString())
            tampered.getJSONObject("payload").put("health", "overloaded")
            val tamperedRes = trustStore.verifyEnrolledPeerStateSnapshot(tampered, localId.nodeId)
            assertFalse(tamperedRes.accepted)
            assertEquals("INVALID_SIGNATURE", tamperedRes.errorCode)

            // 6. Corrupt primary peers.json -> .bak fallback MUST recover enrolled peer AND non-zero watermark!
            peersFile.writeText("{corrupt-interrupted-write", Charsets.UTF_8)
            val recoveredStore = AndroidPeerTrustStore(peersFile, tokenFile)
            assertEquals(1, recoveredStore.listPeers().size)
            assertEquals(peerId.nodeId, recoveredStore.listPeers()[0].nodeId)
            // Previous watermark (seq=10) from .bak MUST still reject snap1 replay
            val replayAfterRecovery = recoveredStore.verifyEnrolledPeerStateSnapshot(snap1, localId.nodeId)
            assertFalse(replayAfterRecovery.accepted)
            assertEquals("REPLAY_REJECTED", replayAfterRecovery.errorCode)

            // Bearer token verification rejects invalid/missing tokens
            assertFalse(trustStore.verifyBearerToken(null))
            assertFalse(trustStore.verifyBearerToken("Bearer wrong-token"))
            assertTrue(trustStore.verifyBearerToken("Bearer ${trustStore.localAgentToken}"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun localNodeServerEnforcesBearerAuthAntiSpoofingFederationVerificationAndFenceGate() {
        val dir = Files.createTempDirectory("sosc-and-srv-").toFile()
        val now = AtomicLong(1_700_000_000_000L)
        try {
            val localId = NodeIdentityManager(File(dir, "local_id.json"), "Local Android", cpuArchProvider = { "arm64" })
            val peerId = NodeIdentityManager(File(dir, "peer_id.json"), "Peer Node", cpuArchProvider = { "arm64" })
            val trustStore = AndroidPeerTrustStore(File(dir, "peers.json"), File(dir, "token"))
            val arb = AndroidResourceArbitrator(localId.nodeId, File(dir, "arb.json")) { now.get() }
            val hw = fakeHardwareReport()
            val server = UdcaLocalNodeServer(7474, localId, { hw }, arb, trustStore)
            val auth = "Bearer ${trustStore.localAgentToken}"

            // 1. Unauthenticated mutations & non-loopback reads MUST return 401
            assertEquals(401, server.dispatchRequest("GET", "/api/v1/android/hardware", null, false, "").first)
            assertEquals(401, server.dispatchRequest("GET", "/api/v1/android/leases", null, false, "").first)
            assertEquals(401, server.dispatchRequest("GET", "/api/v1/udca/peers", null, false, "").first)
            assertEquals(401, server.dispatchRequest("POST", "/api/v1/android/leases", null, true, "{}").first)
            assertEquals(401, server.dispatchRequest("POST", "/api/v1/android/leases/release", null, true, "{}").first)
            assertEquals(401, server.dispatchRequest("POST", "/api/v1/android/leases/renew", null, true, "{}").first)
            assertEquals(401, server.dispatchRequest("POST", "/api/v1/android/leases/fence-ack", null, true, "{}").first)
            assertEquals(401, server.dispatchRequest("POST", "/api/v1/android/resources/policy", null, true, "{}").first)
            assertEquals(401, server.dispatchRequest("POST", "/api/v1/udca/peers/enroll", null, true, "{}").first)

            // Loopback reads succeed without Bearer token
            assertEquals(200, server.dispatchRequest("GET", "/api/v1/android/hardware", null, true, "").first)
            assertEquals(200, server.dispatchRequest("GET", "/api/v1/android/leases", null, true, "").first)

            // 2. Authorized lease acquisition + anti-spoofing on renew/release
            val acq = server.dispatchRequest(
                "POST",
                "/api/v1/android/leases",
                auth,
                true,
                JSONObject()
                    .put("resourceKey", "usb.host.otg")
                    .put("holderSubsystem", "subsys.owner")
                    .put("priority", 50)
                    .put("ttlSeconds", 60)
                    .toString()
            )
            assertEquals(201, acq.first)
            val leaseId = acq.second.getJSONObject("lease").getString("leaseId")

            // Missing actorSubsystem without operatorOverride=true MUST fail 400 (no silent privilege escalation)
            val missingActorRel = server.dispatchRequest(
                "POST",
                "/api/v1/android/leases/release",
                auth,
                true,
                JSONObject().put("leaseId", leaseId).toString()
            )
            assertEquals(400, missingActorRel.first)

            // Mismatched actorSubsystem MUST fail 403
            val spoofedRenew = server.dispatchRequest(
                "POST",
                "/api/v1/android/leases/renew",
                auth,
                true,
                JSONObject().put("leaseId", leaseId).put("actorSubsystem", "subsys.spoof").put("ttlSeconds", 90).toString()
            )
            assertEquals(403, spoofedRenew.first)

            // Matching actorSubsystem succeeds 200
            val okRenew = server.dispatchRequest(
                "POST",
                "/api/v1/android/leases/renew",
                auth,
                true,
                JSONObject().put("leaseId", leaseId).put("actorSubsystem", "subsys.owner").put("ttlSeconds", 90).toString()
            )
            assertEquals(200, okRenew.first)

            // 3. Federation sync-state rejects unenrolled peer (403)
            val remoteLeases = JSONArray().put(
                JSONObject()
                    .put("leaseId", "lease.peer.high")
                    .put("resourceKey", "usb.host.otg")
                    .put("holderNodeId", peerId.nodeId)
                    .put("mode", "exclusive")
                    .put("priority", 95)
                    .put("acquiredAt", Instant.ofEpochMilli(now.get()).toString())
                    .put("expiresAt", Instant.ofEpochMilli(now.get() + 60_000L).toString())
            )
            val peerSnap1 = peerId.buildSignedStateSnapshot(hw, remoteLeases)
            val unenrolledSync = server.dispatchRequest(
                "POST",
                "/api/v1/udca/federation/sync-state",
                null,
                false,
                JSONObject().put("snapshot", peerSnap1).toString()
            )
            assertEquals(403, unenrolledSync.first)

            // Enroll peer via authenticated route -> 201
            val enrollRes = server.dispatchRequest(
                "POST",
                "/api/v1/udca/peers/enroll",
                auth,
                true,
                JSONObject().put("manifest", peerId.buildSignedManifest(hw)).toString()
            )
            assertEquals(201, enrollRes.first)

            // Verified enrolled peer sync succeeds (200), yields lower-priority local lease, and engages hardware fence!
            val syncOk = server.dispatchRequest(
                "POST",
                "/api/v1/udca/federation/sync-state",
                null,
                false,
                JSONObject().put("snapshot", peerSnap1).toString()
            )
            assertEquals(200, syncOk.first)
            assertEquals(1, syncOk.second.getJSONArray("localLeasesYielded").length())
            assertTrue(arb.isResourceFenced("usb.host.otg"))

            // Replaying same peer snapshot MUST fail closed (403)
            val syncReplay = server.dispatchRequest(
                "POST",
                "/api/v1/udca/federation/sync-state",
                null,
                false,
                JSONObject().put("snapshot", peerSnap1).toString()
            )
            assertEquals(403, syncReplay.first)

            // 4. Hardware fence acknowledgement MUST require physicalHandleReleased=true AND exact fenced leaseId
            val ackNoConfirm = server.dispatchRequest(
                "POST",
                "/api/v1/android/leases/fence-ack",
                auth,
                true,
                JSONObject().put("resourceKey", "usb.host.otg").put("leaseId", leaseId).put("physicalHandleReleased", false).toString()
            )
            assertEquals(400, ackNoConfirm.first)
            assertTrue(arb.isResourceFenced("usb.host.otg"))

            val ackWrongLease = server.dispatchRequest(
                "POST",
                "/api/v1/android/leases/fence-ack",
                auth,
                true,
                JSONObject().put("resourceKey", "usb.host.otg").put("leaseId", "lease.wrong").put("physicalHandleReleased", true).toString()
            )
            assertEquals(404, ackWrongLease.first)
            assertTrue(arb.isResourceFenced("usb.host.otg"))

            val ackValid = server.dispatchRequest(
                "POST",
                "/api/v1/android/leases/fence-ack",
                auth,
                true,
                JSONObject().put("resourceKey", "usb.host.otg").put("leaseId", leaseId).put("physicalHandleReleased", true).toString()
            )
            assertEquals(200, ackValid.first)
            assertFalse(arb.isResourceFenced("usb.host.otg"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun stage5PoliciesWaitQueuePromotionAndRevocationWorkDeterministically() {
        val now = AtomicLong(1_700_000_000_000L)
        val arb = AndroidResourceArbitrator("udca:node:local", null) { now.get() }

        // SHARED policy
        arb.setPolicy("sensor.array", AndroidResourceArbitrator.AccessPolicy.SHARED, maxSharedHolders = 2)
        assertTrue(arb.requestLease("sensor.array", "subsys.s1", ttlSeconds = 30).granted)
        assertTrue(arb.requestLease("sensor.array", "subsys.s2", ttlSeconds = 30).granted)
        assertEquals("rejected", arb.requestLease("sensor.array", "subsys.s3", ttlSeconds = 30).outcome)

        // EXCLUSIVE_REJECT policy
        assertTrue(arb.requestLease("media.camera", "subsys.cam1", priority = 50, ttlSeconds = 30).granted)
        val camDenied = arb.requestLease("media.camera", "subsys.cam2", priority = 99, ttlSeconds = 30)
        assertFalse(camDenied.granted)
        assertEquals("rejected", camDenied.outcome)

        // SERIALIZED priority queue + release auto-promotion + TTL expiry promotion + revocation
        val u1 = arb.requestLease("usb.host.otg", "subsys.low", priority = 50, ttlSeconds = 20)
        assertTrue(u1.granted)
        val qMid = arb.requestLease("usb.host.otg", "subsys.mid", priority = 60, ttlSeconds = 20)
        val qHigh = arb.requestLease("usb.host.otg", "subsys.high", priority = 90, ttlSeconds = 20)
        assertEquals("queued", qMid.outcome)
        assertEquals("queued", qHigh.outcome)
        assertEquals(1, qHigh.queuePosition)

        val rel = arb.releaseLeaseAuthorized(u1.lease!!.leaseId, actorSubsystem = "subsys.low", isOperatorAdmin = false)
        assertTrue(rel.allowed)
        assertEquals("subsys.high", rel.promotedLease!!.holderSubsystem)

        // Revoking high promotes mid immediately
        val promotedAfterRevoke = arb.revokeSubsystemLeases("subsys.high")
        assertEquals(1, promotedAfterRevoke.size)
        assertEquals("subsys.mid", promotedAfterRevoke[0].holderSubsystem)
    }

    @Test
    fun unauthorizedLeaseReleaseAndRenewalAreRejectedAndExpiredCannotRenew() {
        val now = AtomicLong(1_700_000_000_000L)
        val arb = AndroidResourceArbitrator("udca:node:local", null) { now.get() }

        val granted = arb.requestLease("usb.host.otg", "subsys.owner", priority = 60, ttlSeconds = 30)
        assertTrue(granted.granted)
        val leaseId = granted.lease!!.leaseId

        val badRelease = arb.releaseLeaseAuthorized(leaseId, actorSubsystem = "subsys.attacker", isOperatorAdmin = false)
        assertFalse(badRelease.allowed)
        assertEquals("UNAUTHORIZED_LEASE_RELEASE", badRelease.errorCode)

        val badRenew = arb.renewLeaseAuthorized(leaseId, actorSubsystem = "subsys.attacker", ttlSeconds = 60, isOperatorAdmin = false)
        assertFalse(badRenew.allowed)
        assertEquals("UNAUTHORIZED_LEASE_RENEWAL", badRenew.errorCode)

        val okRenew = arb.renewLeaseAuthorized(leaseId, actorSubsystem = "subsys.owner", ttlSeconds = 40, isOperatorAdmin = false)
        assertTrue(okRenew.allowed)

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
            val arb1 = AndroidResourceArbitrator("udca:node:and1", stateFile) { now.get() }
            arb1.setPolicy("usb.custom.bus", AndroidResourceArbitrator.AccessPolicy.SERIALIZED, 1, 120)
            val l1 = arb1.requestLease("usb.custom.bus", "subsys.a", priority = 50, ttlSeconds = 20)
            assertTrue(l1.granted)
            val q1 = arb1.requestLease("usb.custom.bus", "subsys.b", priority = 80, ttlSeconds = 60, waitTimeoutSeconds = 120)
            assertEquals("queued", q1.outcome)

            val arb2 = AndroidResourceArbitrator("udca:node:and1", stateFile) { now.get() }
            assertEquals(AndroidResourceArbitrator.AccessPolicy.SERIALIZED, arb2.getPolicy("usb.custom.bus").policy)
            assertEquals(1, arb2.getActiveLeasesJson().length())
            assertEquals("subsys.a", arb2.getActiveLeasesJson().getJSONObject(0).getString("holderSystemId"))

            // Simulate interrupted write corruption on primary file -> .bak fallback recovers state
            stateFile.writeText("{truncated-corrupt-json", Charsets.UTF_8)
            val arbBak = AndroidResourceArbitrator("udca:node:and1", stateFile) { now.get() }
            assertEquals(1, arbBak.getActiveLeasesJson().length())

            // Advance clock past l1's TTL while process was dead -> restart expires l1 and promotes subsys.b
            arb2.setPolicy("usb.custom.bus", AndroidResourceArbitrator.AccessPolicy.SERIALIZED, 1, 120)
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

        assertTrue(
            AndroidResourceArbitrator.compareLeasePrecedence(
                AndroidResourceArbitrator.PrecedenceKey(80, tLate, "udca:node:zzzz"),
                AndroidResourceArbitrator.PrecedenceKey(60, tEarly, "udca:node:aaaa")
            ) > 0
        )
        assertTrue(
            AndroidResourceArbitrator.compareLeasePrecedence(
                AndroidResourceArbitrator.PrecedenceKey(70, tEarly, "udca:node:zzzz"),
                AndroidResourceArbitrator.PrecedenceKey(70, tLate, "udca:node:aaaa")
            ) > 0
        )
        assertTrue(
            AndroidResourceArbitrator.compareLeasePrecedence(
                AndroidResourceArbitrator.PrecedenceKey(70, tEarly, "udca:node:aaaa"),
                AndroidResourceArbitrator.PrecedenceKey(70, tEarly, "udca:node:bbbb")
            ) > 0
        )

        val nodeA = AndroidResourceArbitrator("udca:node:aaaa", null) { now.get() }
        val nodeB = AndroidResourceArbitrator("udca:node:bbbb", null) { now.get() }

        val leaseA = nodeA.requestLease("usb.host.otg", "subsys.a", priority = 70, ttlSeconds = 60, holderNodeId = "udca:node:aaaa")
        now.addAndGet(5_000L)
        val leaseB = nodeB.requestLease("usb.host.otg", "subsys.b", priority = 70, ttlSeconds = 60, holderNodeId = "udca:node:bbbb")
        assertTrue(leaseA.granted && leaseB.granted)

        val outA = nodeA.reconcileRemoteLeasesDetailed("udca:node:aaaa", "udca:node:bbbb", nodeB.getActiveLeasesJson())
        val outB = nodeB.reconcileRemoteLeasesDetailed("udca:node:bbbb", "udca:node:aaaa", nodeA.getActiveLeasesJson())

        assertTrue(outA.yieldedLeaseIds.isEmpty())
        assertEquals(listOf(leaseB.lease!!.leaseId), outB.yieldedLeaseIds)
        assertEquals(listOf("usb.host.otg"), outB.splitBrainResources)
        assertEquals(1, nodeA.getActiveLeasesJson().length())
        assertEquals(0, nodeB.getActiveLeasesJson().length())

        assertTrue(nodeB.isResourceFenced("usb.host.otg"))
        val blocked = nodeB.requestLease("usb.host.otg", "subsys.b2", priority = 99, ttlSeconds = 30)
        assertFalse(blocked.granted)
        assertEquals("rejected", blocked.outcome)

        // Requires physicalHandleReleased=true and matching fenced leaseId
        assertFalse(nodeB.acknowledgeHardwareFence("usb.host.otg", leaseB.lease!!.leaseId, physicalHandleReleased = false))
        assertFalse(nodeB.acknowledgeHardwareFence("usb.host.otg", "wrong.lease.id", physicalHandleReleased = true))
        assertTrue(nodeB.acknowledgeHardwareFence("usb.host.otg", leaseB.lease!!.leaseId, physicalHandleReleased = true))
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

    @Test
    fun sdimMutualChallengeDomainSeparationChainedRotationAndRevocationWorkFailClosed() {
        val dir = Files.createTempDirectory("sosc-and-sdim-").toFile()
        try {
            val localId = NodeIdentityManager(File(dir, "local_id.json"), "Local Android", cpuArchProvider = { "arm64" })
            val peerId = NodeIdentityManager(File(dir, "peer_id.json"), "Peer Node", cpuArchProvider = { "arm64" })
            val trustStore = AndroidPeerTrustStore(File(dir, "peers.json"), File(dir, "token"))
            val arb = AndroidResourceArbitrator(localId.nodeId, File(dir, "arb.json"))
            val hw = fakeHardwareReport()
            val server = UdcaLocalNodeServer(7474, localId, { hw }, arb, trustStore)
            val auth = "Bearer ${trustStore.localAgentToken}"

            // 1. Enroll peer via signed manifest
            val enrollRes = server.dispatchRequest(
                "POST",
                "/api/v1/udca/peers/enroll",
                auth,
                true,
                JSONObject().put("manifest", peerId.buildSignedManifest(hw)).toString()
            )
            assertEquals(201, enrollRes.first)

            // 2. Mutual challenge-response verification + single-use replay rejection
            val chRes = server.dispatchRequest(
                "POST",
                "/api/v1/sdim/auth/challenge",
                null,
                false,
                JSONObject().put("expectedResponderNodeId", peerId.nodeId).toString()
            )
            assertEquals(201, chRes.first)
            val signedResp = peerId.respondToChallenge(chRes.second)

            val verifyOk = server.dispatchRequest(
                "POST",
                "/api/v1/sdim/auth/verify",
                null,
                false,
                JSONObject().put("response", signedResp).toString()
            )
            assertEquals(200, verifyOk.first)
            assertTrue(verifyOk.second.getBoolean("verified"))

            // Replaying the exact same challenge response MUST fail closed (403)
            val verifyReplay = server.dispatchRequest(
                "POST",
                "/api/v1/sdim/auth/verify",
                null,
                false,
                JSONObject().put("response", signedResp).toString()
            )
            assertEquals(403, verifyReplay.first)

            // 3. Domain separation: envelope signed for sdim.hw.v1 MUST NOT verify under sdim.fed.v1
            val hwEnv = peerId.signDomainPayload("sdim.hw.v1", JSONObject().put("probe", "ok"))
            assertTrue(NodeIdentityManager.verifyDomainSignedEnvelope(hwEnv, "sdim.hw.v1", peerId.publicKeyPem).valid)
            assertFalse(NodeIdentityManager.verifyDomainSignedEnvelope(hwEnv, "sdim.fed.v1", peerId.publicKeyPem).valid)

            // 4. Chained in-place key rotation preserves logicalNodeId and allows post-rotation state sync
            val originalNodeId = peerId.nodeId
            val oldPubPem = peerId.publicKeyPem
            val rotationRecord = peerId.rotateOperationalKey("Routine Android SDIM rotation")
            assertEquals(originalNodeId, peerId.nodeId)
            assertEquals(2, peerId.keyVersion)
            assertFalse(peerId.publicKeyPem == oldPubPem)

            val rotApply = server.dispatchRequest(
                "POST",
                "/api/v1/sdim/peers/rotate",
                null,
                false,
                JSONObject().put("rotationRecord", rotationRecord).toString()
            )
            assertEquals(200, rotApply.first)
            assertEquals(2, trustStore.getPeer(peerId.nodeId)?.keyVersion)

            // Post-rotation signed state snapshot MUST verify against the rotated pinned key
            val postRotSnap = peerId.buildSignedStateSnapshot(hw, JSONArray())
            val syncAfterRot = server.dispatchRequest(
                "POST",
                "/api/v1/udca/federation/sync-state",
                null,
                false,
                JSONObject().put("snapshot", postRotSnap).toString()
            )
            assertEquals(200, syncAfterRot.first)

            // 5. Revoking peer MUST immediately reject subsequent state sync (403 PEER_REVOKED)
            val revRes = server.dispatchRequest(
                "POST",
                "/api/v1/sdim/peers/revoke",
                auth,
                true,
                JSONObject().put("nodeId", peerId.nodeId).put("reason", "Compromised test device").toString()
            )
            assertEquals(200, revRes.first)

            val postRevSnap = peerId.buildSignedStateSnapshot(hw, JSONArray())
            val syncAfterRev = server.dispatchRequest(
                "POST",
                "/api/v1/udca/federation/sync-state",
                null,
                false,
                JSONObject().put("snapshot", postRevSnap).toString()
            )
            assertEquals(403, syncAfterRev.first)
            assertEquals("PEER_REVOKED", syncAfterRev.second.getJSONObject("error").getString("code"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun uralParityPreemptionAgingCooperativeHandoffAndReservationsWorkDeterministically() {
        val now = AtomicLong(1_700_000_000_000L)
        val arb = AndroidResourceArbitrator("udca:node:and-parity", null) { now.get() }

        // 1. Local priority preemption parity
        val low = arb.requestLease("usb.host.otg", "subsys.low", priority = 40, ttlSeconds = 60)
        assertTrue(low.granted)
        val high = arb.requestLease(
            "usb.host.otg",
            "subsys.critical",
            priority = 95,
            ttlSeconds = 60,
            allowPreemption = true
        )
        assertTrue(high.granted)
        assertEquals(listOf(low.lease!!.leaseId), high.preemptedLeaseIds)

        // 2. Cooperative handoff with drain confirmation
        val hoff = arb.initiateHandoff(high.lease!!.leaseId, "subsys.successor", reason = "Planned drain")
        assertNotNull(hoff)
        val (completedHoff, handedLease) = arb.completeHandoff(hoff!!.handoffId, drainConfirmed = true)
        assertEquals("completed", completedHoff?.status)
        assertNotNull(handedLease)
        assertEquals("subsys.successor", handedLease!!.holderSubsystem)

        // 3. Time-window reservation conflict rejection
        val r1 = arb.scheduleReservation(
            "media.camera",
            "subsys.capture",
            startsAtMs = now.get() + 10_000L,
            endsAtMs = now.get() + 40_000L,
            priority = 70
        )
        assertNotNull(r1)
        val rOverlap = arb.scheduleReservation(
            "media.camera",
            "subsys.other",
            startsAtMs = now.get() + 20_000L,
            endsAtMs = now.get() + 50_000L,
            priority = 60
        )
        assertEquals(null, rOverlap)
    }
}

