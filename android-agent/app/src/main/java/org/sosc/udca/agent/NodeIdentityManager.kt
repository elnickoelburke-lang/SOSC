package org.sosc.udca.agent

import android.content.Context
import android.os.Build
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.util.PrivateKeyFactory
import org.bouncycastle.crypto.util.PrivateKeyInfoFactory
import org.bouncycastle.crypto.util.PublicKeyFactory
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * Hardware-neutral UDCA v1.1 + SDIM v1.0 Universal Node Identity Manager for Android.
 *
 * Security & lifecycle capabilities:
 * - Persists a stable logical `nodeId` (`udca:node:<24-hex-sha256(genesis SPKI DER)>`) across restarts
 *   and across chained in-place operational key rotations (`keyVersion` 1 -> 2 -> ...).
 * - When `SdimKeystoreProvider` is available on Android (StrongBox or TEE Keystore), wraps the Ed25519
 *   private key at rest using AES-256-GCM and automatically migrates legacy plaintext key files.
 * - Supports domain-separated signing (`sdim.lifecycle.v1`, `sdim.fed.v1`, `sdim.arb.v1`, `sdim.hw.v1`),
 *   live mutual challenge-response with single-use nonces, and wire-compatible verification with SoSC Core.
 */
class NodeIdentityManager(
    private val keyFile: File,
    private val deviceDisplayName: String = defaultDeviceDisplayName(),
    private val cpuArchProvider: () -> String = { mapAndroidAbiToUdcaArch() },
    private val keystoreProvider: SdimKeystoreProvider? = null
) {
    constructor(context: Context) : this(
        keyFile = File(context.filesDir, "udca_ed25519_identity.json"),
        keystoreProvider = SdimKeystoreProvider(context)
    )

    data class SignatureVerificationResult(
        val valid: Boolean,
        val reason: String? = null
    )

    private data class PendingChallenge(
        val challengeId: String,
        val verifierNodeId: String,
        val expectedResponderNodeId: String?,
        val nonce: String,
        val expiresAtMs: Long
    )

    private val sequence = AtomicInteger(0)
    private val lastSnapshotTimestampMs = AtomicLong(0L)
    private val pendingChallenges = ConcurrentHashMap<String, PendingChallenge>()

    val nodeId: String
    @Volatile
    var publicKeyPem: String
        private set
    @Volatile
    var keyVersion: Int = 1
        private set
    @Volatile
    private var createdAt: String = Instant.now().toString()
    @Volatile
    private var rotatedAt: String? = null

    @Volatile
    private var privateKey: Ed25519PrivateKeyParameters
    @Volatile
    private var publicKey: Ed25519PublicKeyParameters

    val assuranceTier: String
        get() = keystoreProvider?.assuranceTier ?: "tier0_software"

    val hardwareBacked: Boolean
        get() = keystoreProvider?.hardwareBacked ?: false

    init {
        if (keyFile.exists()) {
            val saved = JSONObject(keyFile.readText(Charsets.UTF_8))
            val wrappedObj = saved.optJSONObject("wrappedPrivateKey")
            val privDer = if (wrappedObj != null && keystoreProvider != null) {
                keystoreProvider.unwrapSecret(wrappedObj)
                    ?: throw SecurityException("Failed to unwrap SDIM Ed25519 private key from Android Keystore.")
            } else {
                Base64.getDecoder().decode(saved.getString("privateKeyDerBase64"))
            }
            val pubDer = Base64.getDecoder().decode(saved.getString("publicKeyDerBase64"))
            privateKey = PrivateKeyFactory.createKey(PrivateKeyInfo.getInstance(privDer)) as Ed25519PrivateKeyParameters
            publicKey = PublicKeyFactory.createKey(SubjectPublicKeyInfo.getInstance(pubDer)) as Ed25519PublicKeyParameters
            publicKeyPem = toPem("PUBLIC KEY", pubDer)
            keyVersion = saved.optInt("keyVersion", 1).coerceAtLeast(1)
            createdAt = saved.optString("createdAt", Instant.now().toString())
            rotatedAt = saved.optString("rotatedAt", "").ifBlank { null }
            // Preserve stable logicalNodeId across rotations; default to genesis SPKI fingerprint
            nodeId = saved.optString("logicalNodeId", "").ifBlank {
                saved.optString("nodeId", "").ifBlank {
                    "udca:node:${sha256Hex(pubDer).substring(0, 24)}"
                }
            }
            // Transparently migrate plaintext key file into Keystore-wrapped format when Keystore is available
            if (wrappedObj == null && keystoreProvider?.isAvailable == true) {
                persistIdentityAtomically(privDer, pubDer)
            }
        } else {
            val gen = Ed25519KeyPairGenerator()
            gen.init(Ed25519KeyGenerationParameters(SecureRandom()))
            val kp = gen.generateKeyPair()
            privateKey = kp.private as Ed25519PrivateKeyParameters
            publicKey = kp.public as Ed25519PublicKeyParameters
            val privDer = PrivateKeyInfoFactory.createPrivateKeyInfo(privateKey).encoded
            val pubDer = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(publicKey).encoded
            publicKeyPem = toPem("PUBLIC KEY", pubDer)
            nodeId = "udca:node:${sha256Hex(pubDer).substring(0, 24)}"
            keyVersion = 1
            createdAt = Instant.now().toString()
            persistIdentityAtomically(privDer, pubDer)
        }
    }

    private fun persistIdentityAtomically(privDer: ByteArray, pubDer: ByteArray) {
        keyFile.parentFile?.mkdirs()
        val json = JSONObject()
            .put("nodeId", nodeId)
            .put("logicalNodeId", nodeId)
            .put("keyVersion", keyVersion)
            .put("publicKeyDerBase64", Base64.getEncoder().encodeToString(pubDer))
            .put("createdAt", createdAt)
        if (rotatedAt != null) {
            json.put("rotatedAt", rotatedAt)
        }

        val wrapped = keystoreProvider?.wrapSecret(privDer)
        if (wrapped != null) {
            json.put("wrappedPrivateKey", wrapped)
        } else {
            json.put("privateKeyDerBase64", Base64.getEncoder().encodeToString(privDer))
        }

        val tmpFile = File(keyFile.parentFile, "${keyFile.name}.tmp")
        tmpFile.writeText(json.toString(2), Charsets.UTF_8)
        tmpFile.setReadable(false, false)
        tmpFile.setReadable(true, true)
        tmpFile.setWritable(false, false)
        tmpFile.setWritable(true, true)
        if (!tmpFile.renameTo(keyFile)) {
            keyFile.writeText(json.toString(2), Charsets.UTF_8)
            tmpFile.delete()
        }
    }

    private fun nextMonotonicTimestampIso(): String {
        val tsMs = lastSnapshotTimestampMs.updateAndGet { prev ->
            val nowMs = System.currentTimeMillis()
            if (nowMs > prev) nowMs else prev + 1L
        }
        return Instant.ofEpochMilli(tsMs).toString()
    }

    private fun buildSdimManifestExtension(): JSONObject {
        val att = keystoreProvider?.attestationJson() ?: JSONObject()
            .put("providerId", "sdim.provider.android_sw.v1")
            .put("storageBackend", "software_fallback")
            .put("assuranceTier", "tier0_software")
            .put("hardwareBacked", false)
            .put("strongBoxBacked", false)
            .put("teeBacked", false)
            .put("tpmAvailable", false)
            .put("osProtected", false)
            .put("evidence", "App-private storage software fallback.")

        val ext = JSONObject()
            .put("sdimVersion", "1.0.0")
            .put("logicalNodeId", nodeId)
            .put("keyVersion", keyVersion)
            .put("assuranceTier", assuranceTier)
            .put("hardwareBacked", hardwareBacked)
            .put("lifecycleState", "ENROLLED_ACTIVE")
            .put("revocationEpoch", 0)
            .put("locators", JSONArray())
            .put("attestation", att)

        val bindingPayload = JSONObject()
            .put("domain", "sdim.hw.v1")
            .put("logicalNodeId", nodeId)
            .put("keyVersion", keyVersion)
            .put("publicKeyPem", publicKeyPem)
        val hwSig = keystoreProvider?.signHardwareBinding(canonicalizeJson(bindingPayload).toByteArray(Charsets.UTF_8))
        if (hwSig != null) {
            ext.put("hwBindingSignatureBase64", hwSig)
        }
        return ext
    }

    fun buildSdimSummaryJson(): JSONObject {
        val att = keystoreProvider?.attestationJson() ?: JSONObject()
            .put("providerId", "sdim.provider.android_sw.v1")
            .put("storageBackend", "software_fallback")
            .put("assuranceTier", "tier0_software")
            .put("hardwareBacked", false)
            .put("strongBoxBacked", false)
            .put("teeBacked", false)
            .put("tpmAvailable", false)
            .put("osProtected", false)
            .put("evidence", "App-private storage software fallback.")
        return JSONObject()
            .put("sdimVersion", "1.0.0")
            .put("logicalNodeId", nodeId)
            .put("keyVersion", keyVersion)
            .put("publicKeyPem", publicKeyPem)
            .put("assuranceTier", assuranceTier)
            .put("hardwareBacked", hardwareBacked)
            .put("lifecycleState", "ENROLLED_ACTIVE")
            .put("createdAt", createdAt)
            .put("rotatedAt", rotatedAt ?: JSONObject.NULL)
            .put("attestation", att)
            .put("securityDomains", JSONArray(listOf("sdim.lifecycle.v1", "sdim.fed.v1", "sdim.arb.v1", "sdim.hw.v1")))
    }

    fun buildSignedManifest(hardware: AndroidHardwareReport): JSONObject {
        val payload = JSONObject()
            .put("udcaVersion", "1.1.0")
            .put("nodeId", nodeId)
            .put("displayName", deviceDisplayName)
            .put("domain", "mobile")
            .put("osClass", "android")
            .put("cpuArch", cpuArchProvider())
            .put("supportedProtocolVersions", JSONArray(listOf("1.1.0", "1.0.0")))
            .put("supportedTransports", JSONArray(listOf("http", "rest")))
            .put("supportedEncodings", JSONArray(listOf("json")))
            .put("advertisedInterfaces", JSONArray(hardware.advertisedUdcaInterfaces))
            .put("registeredSystemCount", 1)
            .put("registeredCapabilityIds", JSONArray(hardware.capabilityIds))
            .put("publicKeyPem", publicKeyPem)
            .put("keyAlgorithm", "Ed25519")
            .put("issuedAt", Instant.now().toString())
            .put("sdim", buildSdimManifestExtension())

        return signCanonicalEnvelope(payload)
    }

    fun buildSignedStateSnapshot(
        hardware: AndroidHardwareReport,
        activeLeases: JSONArray = JSONArray(),
        contendedResources: JSONArray = JSONArray(),
        verifiedPeerIds: JSONArray = JSONArray()
    ): JSONObject {
        val caps = JSONArray()
        for (capId in hardware.capabilityIds) {
            caps.put(
                JSONObject()
                    .put("capabilityId", capId)
                    .put("systemId", "sys.android.$nodeId")
                    .put("category", "mobile_hardware")
                    .put("verificationStatus", "AVAILABLE")
            )
        }

        val health = when {
            hardware.memoryUtilizationPct >= 95.0 -> "overloaded"
            hardware.batteryPct in 0..10 -> "degraded"
            else -> "healthy"
        }

        val workload = JSONObject()
            .put("cpuLoad1m", 0.0)
            .put("cpuCount", Runtime.getRuntime().availableProcessors())
            .put("freeMemoryMb", hardware.freeMemoryMb)
            .put("totalMemoryMb", hardware.totalMemoryMb)
            .put("memoryUtilizationPct", hardware.memoryUtilizationPct)
            .put("uptimeSeconds", hardware.uptimeSeconds)

        val payload = JSONObject()
            .put("udcaVersion", "1.1.0")
            .put("nodeId", nodeId)
            .put("displayName", deviceDisplayName)
            .put("sequenceNumber", sequence.incrementAndGet())
            .put("capturedAt", nextMonotonicTimestampIso())
            .put("operatingMode", "hybrid")
            .put("health", health)
            .put("workload", workload)
            .put("capabilities", caps)
            .put("activeLeases", activeLeases)
            .put("contendedResources", contendedResources)
            .put("verifiedPeerIds", verifiedPeerIds)
            .put("publicKeyPem", publicKeyPem)
            .put("sdimKeyVersion", keyVersion)

        return signCanonicalEnvelope(payload)
    }

    fun signCanonicalEnvelope(payload: JSONObject): JSONObject {
        val canonical = canonicalizeJson(payload)
        val payloadBytes = canonical.toByteArray(Charsets.UTF_8)
        val signer = Ed25519Signer()
        signer.init(true, privateKey)
        signer.update(payloadBytes, 0, payloadBytes.size)
        val signature = signer.generateSignature()

        return JSONObject()
            .put("payload", payload)
            .put("signatureBase64", Base64.getEncoder().encodeToString(signature))
            .put("payloadSha256", sha256Hex(payloadBytes))
    }

    /**
     * Domain-separated SDIM signing wire-compatible with `src/core/sdim/engine.ts`.
     */
    fun signDomainPayload(domain: String, payload: JSONObject): JSONObject {
        val framed = JSONObject()
            .put("domain", domain)
            .put("nodeId", nodeId)
            .put("keyVersion", keyVersion)
            .put("payload", payload)
        val bytes = canonicalizeJson(framed).toByteArray(Charsets.UTF_8)
        val signer = Ed25519Signer()
        signer.init(true, privateKey)
        signer.update(bytes, 0, bytes.size)
        val sig = signer.generateSignature()

        val env = JSONObject()
            .put("domain", domain)
            .put("nodeId", nodeId)
            .put("keyVersion", keyVersion)
            .put("publicKeyPem", publicKeyPem)
            .put("payload", payload)
            .put("payloadSha256", sha256Hex(bytes))
            .put("signatureBase64", Base64.getEncoder().encodeToString(sig))

        val hwSig = keystoreProvider?.signHardwareBinding(bytes)
        if (hwSig != null) {
            env.put("hwBindingSignatureBase64", hwSig)
        }
        return env
    }

    fun issueChallenge(expectedResponderNodeId: String? = null, ttlSeconds: Int = 60): JSONObject {
        val nowMs = System.currentTimeMillis()
        val boundedTtl = ttlSeconds.coerceIn(10, 300)
        val expiresAtMs = nowMs + boundedTtl * 1000L
        val idBytes = ByteArray(8)
        val nonceBytes = ByteArray(32)
        SecureRandom().nextBytes(idBytes)
        SecureRandom().nextBytes(nonceBytes)
        val challengeId = "sdim_ch_${idBytes.joinToString("") { "%02x".format(it) }}"
        val nonce = nonceBytes.joinToString("") { "%02x".format(it) }
        val target = expectedResponderNodeId?.trim()?.ifBlank { null }

        pendingChallenges[challengeId] = PendingChallenge(
            challengeId = challengeId,
            verifierNodeId = nodeId,
            expectedResponderNodeId = target,
            nonce = nonce,
            expiresAtMs = expiresAtMs
        )
        // Prune expired challenges
        pendingChallenges.entries.removeIf { it.value.expiresAtMs <= nowMs }

        val obj = JSONObject()
            .put("challengeId", challengeId)
            .put("verifierNodeId", nodeId)
            .put("nonce", nonce)
            .put("issuedAt", Instant.ofEpochMilli(nowMs).toString())
            .put("expiresAt", Instant.ofEpochMilli(expiresAtMs).toString())
        if (target != null) {
            obj.put("expectedResponderNodeId", target)
        }
        return obj
    }

    fun respondToChallenge(challenge: JSONObject): JSONObject {
        val challengeId = challenge.optString("challengeId", "").trim()
        val verifierNodeId = challenge.optString("verifierNodeId", "").trim()
        val nonce = challenge.optString("nonce", "").trim()
        val expiresAt = challenge.optString("expiresAt", "")
        if (challengeId.isEmpty() || verifierNodeId.isEmpty() || nonce.isEmpty()) {
            throw IllegalArgumentException("Challenge missing challengeId, verifierNodeId, or nonce.")
        }
        val expMs = AndroidPeerTrustStore.parseIsoTimestampMs(expiresAt) ?: 0L
        if (expMs <= System.currentTimeMillis()) {
            throw IllegalArgumentException("Cannot respond to an expired SDIM challenge.")
        }
        val payload = JSONObject()
            .put("challengeId", challengeId)
            .put("verifierNodeId", verifierNodeId)
            .put("responderNodeId", nodeId)
            .put("keyVersion", keyVersion)
            .put("nonce", nonce)
            .put("respondedAt", Instant.now().toString())
            .put("assuranceTier", assuranceTier)
            .put("hardwareBacked", hardwareBacked)
            .put("locators", JSONArray())
        return signDomainPayload("sdim.fed.v1", payload)
    }

    fun verifyChallengeResponse(
        response: JSONObject?,
        pinnedPublicKeyPem: String,
        expectedKeyVersion: Int? = null
    ): SignatureVerificationResult {
        val nowMs = System.currentTimeMillis()
        pendingChallenges.entries.removeIf { it.value.expiresAtMs <= nowMs }
        val payload = response?.optJSONObject("payload")
            ?: return SignatureVerificationResult(false, "Challenge response missing payload.")
        val challengeId = payload.optString("challengeId", "").trim()
        val pending = pendingChallenges[challengeId]
            ?: return SignatureVerificationResult(false, "Challenge unknown, expired, or already consumed (replay rejected).")
        if (pending.expiresAtMs <= nowMs) {
            pendingChallenges.remove(challengeId)
            return SignatureVerificationResult(false, "Challenge expired.")
        }
        if (payload.optString("nonce") != pending.nonce ||
            payload.optString("verifierNodeId") != pending.verifierNodeId
        ) {
            return SignatureVerificationResult(false, "Challenge nonce or verifierNodeId mismatch.")
        }
        if (pending.expectedResponderNodeId != null &&
            payload.optString("responderNodeId") != pending.expectedResponderNodeId
        ) {
            return SignatureVerificationResult(false, "Responder nodeId does not match expected target.")
        }
        if (expectedKeyVersion != null && response.optInt("keyVersion", 0) != expectedKeyVersion) {
            return SignatureVerificationResult(false, "Challenge response keyVersion mismatch.")
        }
        val sig = verifyDomainSignedEnvelope(response, "sdim.fed.v1", pinnedPublicKeyPem)
        if (!sig.valid) return sig

        // Consume single-use nonce so any replay fails closed
        pendingChallenges.remove(challengeId)
        return SignatureVerificationResult(true)
    }

    /**
     * Rotates the operational Ed25519 key in place while keeping `nodeId` (logical identity) stable.
     * Produces a dual-signed `SdimKeyRotationRecord` wire-compatible with SoSC Core.
     */
    @Synchronized
    fun rotateOperationalKey(
        reason: String = "Scheduled SDIM operational key rotation",
        graceWindowSeconds: Int = 300
    ): JSONObject {
        val gen = Ed25519KeyPairGenerator()
        gen.init(Ed25519KeyGenerationParameters(SecureRandom()))
        val kp = gen.generateKeyPair()
        val newPriv = kp.private as Ed25519PrivateKeyParameters
        val newPub = kp.public as Ed25519PublicKeyParameters
        val newPrivDer = PrivateKeyInfoFactory.createPrivateKeyInfo(newPriv).encoded
        val newPubDer = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(newPub).encoded
        val newPubPem = toPem("PUBLIC KEY", newPubDer)
        val nowIso = Instant.now().toString()
        val nextVer = keyVersion + 1

        val payload = JSONObject()
            .put("logicalNodeId", nodeId)
            .put("fromKeyVersion", keyVersion)
            .put("toKeyVersion", nextVer)
            .put("previousPublicKeyPem", publicKeyPem)
            .put("newPublicKeyPem", newPubPem)
            .put("rotatedAt", nowIso)
            .put("reason", reason)
            .put("graceWindowSeconds", graceWindowSeconds.coerceIn(0, 86400))

        val framed = JSONObject()
            .put("domain", "sdim.lifecycle.v1")
            .put("payload", payload)
        val bytes = canonicalizeJson(framed).toByteArray(Charsets.UTF_8)

        val prevSigner = Ed25519Signer()
        prevSigner.init(true, privateKey)
        prevSigner.update(bytes, 0, bytes.size)
        val prevSig = prevSigner.generateSignature()

        val newSigner = Ed25519Signer()
        newSigner.init(true, newPriv)
        newSigner.update(bytes, 0, bytes.size)
        val newSig = newSigner.generateSignature()

        privateKey = newPriv
        publicKey = newPub
        publicKeyPem = newPubPem
        keyVersion = nextVer
        rotatedAt = nowIso
        persistIdentityAtomically(newPrivDer, newPubDer)

        val record = JSONObject()
            .put("domain", "sdim.lifecycle.v1")
            .put("payload", payload)
            .put("payloadSha256", sha256Hex(bytes))
            .put("previousKeySignatureBase64", Base64.getEncoder().encodeToString(prevSig))
            .put("newKeySignatureBase64", Base64.getEncoder().encodeToString(newSig))

        val hwSig = keystoreProvider?.signHardwareBinding(bytes)
        if (hwSig != null) {
            record.put("hwRootSignatureBase64", hwSig)
        }
        return record
    }

    companion object {
        /**
         * Cryptographically verifies any UDCA v1.0/v1.1 signed manifest or signed node state snapshot.
         * Supports both genesis (`keyVersion == 1`) SPKI fingerprint binding and pinned rotated keys (`keyVersion > 1`).
         */
        fun verifySignedEnvelope(
            envelope: JSONObject?,
            expectedPublicKeyPem: String? = null
        ): SignatureVerificationResult {
            return try {
                if (envelope == null) {
                    return SignatureVerificationResult(false, "Signed envelope is missing.")
                }
                val payload = envelope.optJSONObject("payload")
                    ?: return SignatureVerificationResult(false, "Envelope missing payload object.")
                val sigB64 = envelope.optString("signatureBase64", "").trim()
                val claimedSha = envelope.optString("payloadSha256", "").trim()
                val pubPem = payload.optString("publicKeyPem", "").trim()
                val claimedNodeId = payload.optString("nodeId", "").trim()

                if (sigB64.isEmpty() || claimedSha.isEmpty() || pubPem.isEmpty() || claimedNodeId.isEmpty()) {
                    return SignatureVerificationResult(
                        false,
                        "Envelope missing nodeId, publicKeyPem, signatureBase64, or payloadSha256."
                    )
                }

                if (expectedPublicKeyPem != null && pubPem != expectedPublicKeyPem.trim()) {
                    return SignatureVerificationResult(
                        false,
                        "Envelope publicKeyPem does not match enrolled peer's pinned key."
                    )
                }

                val spkiDer = decodePem(pubPem)
                    ?: return SignatureVerificationResult(false, "Invalid PEM encoding for Ed25519 public key.")

                val sdimKeyVer = payload.optInt(
                    "sdimKeyVersion",
                    payload.optJSONObject("sdim")?.optInt("keyVersion", 1) ?: 1
                )
                val isPinnedRotatedKey = expectedPublicKeyPem != null && sdimKeyVer > 1
                if (!isPinnedRotatedKey) {
                    val expectedNodeId = "udca:node:${sha256Hex(spkiDer).substring(0, 24)}"
                    if (claimedNodeId != expectedNodeId) {
                        return SignatureVerificationResult(
                            false,
                            "Envelope nodeId \"$claimedNodeId\" does not match SPKI fingerprint \"$expectedNodeId\"."
                        )
                    }
                }

                val canonical = canonicalizeJson(payload)
                val payloadBytes = canonical.toByteArray(Charsets.UTF_8)
                val computedSha = sha256Hex(payloadBytes)
                if (!MessageDigest.isEqual(computedSha.toByteArray(Charsets.UTF_8), claimedSha.toByteArray(Charsets.UTF_8))) {
                    return SignatureVerificationResult(false, "Envelope payloadSha256 mismatch (payload tampered).")
                }

                val pubKeyParams = PublicKeyFactory.createKey(SubjectPublicKeyInfo.getInstance(spkiDer))
                    as? Ed25519PublicKeyParameters
                    ?: return SignatureVerificationResult(false, "Public key is not a valid Ed25519 key.")

                val sigBytes = Base64.getDecoder().decode(sigB64)
                val verifier = Ed25519Signer()
                verifier.init(false, pubKeyParams)
                verifier.update(payloadBytes, 0, payloadBytes.size)
                if (!verifier.verifySignature(sigBytes)) {
                    return SignatureVerificationResult(false, "Ed25519 cryptographic signature verification failed.")
                }

                SignatureVerificationResult(true)
            } catch (e: Exception) {
                SignatureVerificationResult(false, "Envelope verification error: ${e.message}")
            }
        }

        fun verifyDomainSignedEnvelope(
            envelope: JSONObject?,
            expectedDomain: String,
            expectedPublicKeyPem: String? = null
        ): SignatureVerificationResult {
            return try {
                if (envelope == null) {
                    return SignatureVerificationResult(false, "SDIM domain envelope missing.")
                }
                val domain = envelope.optString("domain", "")
                if (domain != expectedDomain) {
                    return SignatureVerificationResult(
                        false,
                        "Domain separation violation: expected \"$expectedDomain\" but got \"$domain\"."
                    )
                }
                val payload = envelope.optJSONObject("payload")
                    ?: return SignatureVerificationResult(false, "SDIM domain envelope missing payload.")
                val pubPem = envelope.optString("publicKeyPem", "").trim()
                val sigB64 = envelope.optString("signatureBase64", "").trim()
                val claimedSha = envelope.optString("payloadSha256", "").trim()
                if (pubPem.isEmpty() || sigB64.isEmpty() || claimedSha.isEmpty()) {
                    return SignatureVerificationResult(false, "SDIM domain envelope missing signature fields.")
                }
                if (expectedPublicKeyPem != null && pubPem != expectedPublicKeyPem.trim()) {
                    return SignatureVerificationResult(false, "SDIM envelope publicKeyPem does not match pinned key.")
                }

                val framed = JSONObject()
                    .put("domain", domain)
                    .put("nodeId", envelope.optString("nodeId", ""))
                    .put("keyVersion", envelope.optInt("keyVersion", 1))
                    .put("payload", payload)
                val bytes = canonicalizeJson(framed).toByteArray(Charsets.UTF_8)
                val computedSha = sha256Hex(bytes)
                if (!MessageDigest.isEqual(computedSha.toByteArray(Charsets.UTF_8), claimedSha.toByteArray(Charsets.UTF_8))) {
                    return SignatureVerificationResult(false, "SDIM domain envelope SHA-256 mismatch.")
                }

                val spkiDer = decodePem(pubPem)
                    ?: return SignatureVerificationResult(false, "Invalid PEM encoding in SDIM envelope.")
                val pubKeyParams = PublicKeyFactory.createKey(SubjectPublicKeyInfo.getInstance(spkiDer))
                    as? Ed25519PublicKeyParameters
                    ?: return SignatureVerificationResult(false, "Public key is not valid Ed25519.")
                val verifier = Ed25519Signer()
                verifier.init(false, pubKeyParams)
                verifier.update(bytes, 0, bytes.size)
                if (!verifier.verifySignature(Base64.getDecoder().decode(sigB64))) {
                    return SignatureVerificationResult(false, "SDIM domain Ed25519 signature verification failed.")
                }
                SignatureVerificationResult(true)
            } catch (e: Exception) {
                SignatureVerificationResult(false, "SDIM domain verification error: ${e.message}")
            }
        }

        fun verifyKeyRotationRecord(
            record: JSONObject?,
            expectedCurrentPublicKeyPem: String,
            expectedCurrentVersion: Int
        ): SignatureVerificationResult {
            return try {
                if (record == null || record.optString("domain") != "sdim.lifecycle.v1") {
                    return SignatureVerificationResult(false, "Rotation record missing or wrong domain.")
                }
                val payload = record.optJSONObject("payload")
                    ?: return SignatureVerificationResult(false, "Rotation record missing payload.")
                val fromVer = payload.optInt("fromKeyVersion", -1)
                val toVer = payload.optInt("toKeyVersion", -1)
                if (fromVer != expectedCurrentVersion || toVer != expectedCurrentVersion + 1) {
                    return SignatureVerificationResult(
                        false,
                        "Non-monotonic key rotation ($fromVer -> $toVer, expected $expectedCurrentVersion -> ${expectedCurrentVersion + 1})."
                    )
                }
                val prevPem = payload.optString("previousPublicKeyPem", "").trim()
                val newPem = payload.optString("newPublicKeyPem", "").trim()
                if (prevPem != expectedCurrentPublicKeyPem.trim()) {
                    return SignatureVerificationResult(false, "Rotation previousPublicKeyPem does not match pinned key.")
                }
                if (newPem.isEmpty() || newPem == prevPem) {
                    return SignatureVerificationResult(false, "Rotated key must be a distinct new public key.")
                }
                val framed = JSONObject()
                    .put("domain", "sdim.lifecycle.v1")
                    .put("payload", payload)
                val bytes = canonicalizeJson(framed).toByteArray(Charsets.UTF_8)
                val computedSha = sha256Hex(bytes)
                val claimedSha = record.optString("payloadSha256", "").trim()
                if (!MessageDigest.isEqual(computedSha.toByteArray(Charsets.UTF_8), claimedSha.toByteArray(Charsets.UTF_8))) {
                    return SignatureVerificationResult(false, "Rotation record SHA-256 digest mismatch.")
                }

                val prevSpki = decodePem(prevPem)
                    ?: return SignatureVerificationResult(false, "Invalid previousPublicKeyPem.")
                val newSpki = decodePem(newPem)
                    ?: return SignatureVerificationResult(false, "Invalid newPublicKeyPem.")
                val prevPub = PublicKeyFactory.createKey(SubjectPublicKeyInfo.getInstance(prevSpki)) as Ed25519PublicKeyParameters
                val newPub = PublicKeyFactory.createKey(SubjectPublicKeyInfo.getInstance(newSpki)) as Ed25519PublicKeyParameters

                val prevVerifier = Ed25519Signer()
                prevVerifier.init(false, prevPub)
                prevVerifier.update(bytes, 0, bytes.size)
                if (!prevVerifier.verifySignature(Base64.getDecoder().decode(record.getString("previousKeySignatureBase64")))) {
                    return SignatureVerificationResult(false, "Previous operational key continuity signature invalid.")
                }

                val newVerifier = Ed25519Signer()
                newVerifier.init(false, newPub)
                newVerifier.update(bytes, 0, bytes.size)
                if (!newVerifier.verifySignature(Base64.getDecoder().decode(record.getString("newKeySignatureBase64")))) {
                    return SignatureVerificationResult(false, "New operational key possession signature invalid.")
                }

                SignatureVerificationResult(true)
            } catch (e: Exception) {
                SignatureVerificationResult(false, "Rotation verification error: ${e.message}")
            }
        }

        /**
         * Deterministic canonical JSON serialization wire-compatible with ECMAScript `JSON.stringify`
         * (sorted object keys, normalized whole-number floating point values so `0.0` -> `0`).
         */
        fun canonicalizeJson(value: Any?): String {
            return when (value) {
                null, JSONObject.NULL -> "null"
                is JSONObject -> {
                    val keys = value.keys().asSequence().toList().sorted()
                    keys.joinToString(prefix = "{", postfix = "}", separator = ",") { k ->
                        "${JSONObject.quote(k)}:${canonicalizeJson(value.get(k))}"
                    }
                }
                is JSONArray -> {
                    (0 until value.length()).joinToString(prefix = "[", postfix = "]", separator = ",") { i ->
                        canonicalizeJson(value.get(i))
                    }
                }
                is String -> JSONObject.quote(value)
                is Double -> {
                    if (value.isFinite() && value % 1.0 == 0.0 && value >= Long.MIN_VALUE.toDouble() && value <= Long.MAX_VALUE.toDouble()) {
                        value.toLong().toString()
                    } else {
                        value.toString()
                    }
                }
                is Float -> {
                    val d = value.toDouble()
                    if (d.isFinite() && d % 1.0 == 0.0 && d >= Long.MIN_VALUE.toDouble() && d <= Long.MAX_VALUE.toDouble()) {
                        d.toLong().toString()
                    } else {
                        value.toString()
                    }
                }
                is Number, is Boolean -> value.toString()
                else -> JSONObject.quote(value.toString())
            }
        }

        private fun decodePem(pem: String): ByteArray? {
            val body = pem.lines()
                .map { it.trim() }
                .filter { it.isNotEmpty() && !it.startsWith("-----BEGIN ") && !it.startsWith("-----END ") }
                .joinToString("")
            if (body.isEmpty()) return null
            return try {
                Base64.getDecoder().decode(body)
            } catch (_: Exception) {
                null
            }
        }

        fun sha256Hex(bytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            return digest.joinToString("") { "%02x".format(it) }
        }

        private fun toPem(label: String, der: ByteArray): String {
            val b64 = Base64.getEncoder().encodeToString(der)
            val lines = b64.chunked(64).joinToString("\n")
            return "-----BEGIN $label-----\n$lines\n-----END $label-----\n"
        }

        private fun defaultDeviceDisplayName(): String {
            return try {
                val mfg = Build.MANUFACTURER?.trim().orEmpty()
                val model = Build.MODEL?.trim().orEmpty()
                val label = "$mfg $model".trim()
                if (label.isNotEmpty()) "SoSC Android Node ($label)" else "SoSC Android Node"
            } catch (_: Throwable) {
                "SoSC Android Node"
            }
        }

        private fun mapAndroidAbiToUdcaArch(): String {
            val primary = try {
                Build.SUPPORTED_ABIS?.firstOrNull()?.lowercase()
            } catch (_: Throwable) {
                null
            } ?: return "unknown"
            return when {
                primary.contains("arm64") -> "arm64"
                primary.contains("armeabi") -> "arm32"
                primary.contains("x86_64") -> "x86_64"
                primary.contains("riscv64") -> "riscv64"
                else -> "unknown"
            }
        }
    }
}
