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
import java.util.concurrent.atomic.AtomicInteger

/**
 * Hardware-neutral UDCA v1.1 Universal Node Identity Manager for Android.
 * Generates and persists a genuine Ed25519 keypair in app-private storage, derives
 * `udca:node:<24-hex-sha256(SPKI DER)>`, signs canonical JSON manifests and state snapshots,
 * and cryptographically verifies incoming peer manifests and state snapshots wire-compatible
 * with SoSC Core (`src/core/udca/identity.ts`).
 */
class NodeIdentityManager(
    private val keyFile: File,
    private val deviceDisplayName: String = "SoSC Android Node (${Build.MANUFACTURER} ${Build.MODEL})",
    private val cpuArchProvider: () -> String = { mapAndroidAbiToUdcaArch() }
) {
    constructor(context: Context) : this(
        keyFile = File(context.filesDir, "udca_ed25519_identity.json")
    )

    data class SignatureVerificationResult(
        val valid: Boolean,
        val reason: String? = null
    )

    private val sequence = AtomicInteger(0)

    val nodeId: String
    val publicKeyPem: String
    private val privateKey: Ed25519PrivateKeyParameters
    private val publicKey: Ed25519PublicKeyParameters

    init {
        if (keyFile.exists()) {
            val saved = JSONObject(keyFile.readText(Charsets.UTF_8))
            val privDer = Base64.getDecoder().decode(saved.getString("privateKeyDerBase64"))
            val pubDer = Base64.getDecoder().decode(saved.getString("publicKeyDerBase64"))
            privateKey = PrivateKeyFactory.createKey(PrivateKeyInfo.getInstance(privDer)) as Ed25519PrivateKeyParameters
            publicKey = PublicKeyFactory.createKey(SubjectPublicKeyInfo.getInstance(pubDer)) as Ed25519PublicKeyParameters
            publicKeyPem = toPem("PUBLIC KEY", pubDer)
            nodeId = "udca:node:${sha256Hex(pubDer).substring(0, 24)}"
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

            keyFile.parentFile?.mkdirs()
            val json = JSONObject()
                .put("nodeId", nodeId)
                .put("privateKeyDerBase64", Base64.getEncoder().encodeToString(privDer))
                .put("publicKeyDerBase64", Base64.getEncoder().encodeToString(pubDer))
                .put("createdAt", Instant.now().toString())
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
            .put("capturedAt", Instant.now().toString())
            .put("operatingMode", "hybrid")
            .put("health", health)
            .put("workload", workload)
            .put("capabilities", caps)
            .put("activeLeases", activeLeases)
            .put("contendedResources", contendedResources)
            .put("verifiedPeerIds", verifiedPeerIds)
            .put("publicKeyPem", publicKeyPem)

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

    companion object {
        /**
         * Cryptographically verifies any UDCA v1.0/v1.1 signed manifest or signed node state snapshot.
         * Wire-identical to `verifySignedManifest` / `verifySignedNodeStateSnapshot` in SoSC Core.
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
                val expectedNodeId = "udca:node:${sha256Hex(spkiDer).substring(0, 24)}"
                if (claimedNodeId != expectedNodeId) {
                    return SignatureVerificationResult(
                        false,
                        "Envelope nodeId \"$claimedNodeId\" does not match SPKI fingerprint \"$expectedNodeId\"."
                    )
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

        private fun mapAndroidAbiToUdcaArch(): String {
            val primary = Build.SUPPORTED_ABIS.firstOrNull()?.lowercase() ?: return "unknown"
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
