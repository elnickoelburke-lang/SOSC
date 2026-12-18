package org.sosc.udca.agent

import android.content.Context
import android.os.Build
import android.util.Base64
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
import java.util.concurrent.atomic.AtomicInteger

/**
 * Hardware-neutral UDCA v1.1 Universal Node Identity Manager for Android.
 * Generates and persists a genuine Ed25519 keypair in app-private storage, derives
 * `udca:node:<24-hex-sha256(SPKI DER)>`, and signs canonical JSON manifests and state snapshots
 * wire-compatible with SoSC Core (`src/core/udca/identity.ts`).
 */
class NodeIdentityManager(context: Context) {
    private val keyFile = File(context.filesDir, "udca_ed25519_identity.json")
    private val sequence = AtomicInteger(0)

    val nodeId: String
    val publicKeyPem: String
    private val privateKey: Ed25519PrivateKeyParameters
    private val publicKey: Ed25519PublicKeyParameters

    init {
        if (keyFile.exists()) {
            val saved = JSONObject(keyFile.readText(Charsets.UTF_8))
            val privDer = Base64.decode(saved.getString("privateKeyDerBase64"), Base64.NO_WRAP)
            val pubDer = Base64.decode(saved.getString("publicKeyDerBase64"), Base64.NO_WRAP)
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

            val json = JSONObject()
                .put("nodeId", nodeId)
                .put("privateKeyDerBase64", Base64.encodeToString(privDer, Base64.NO_WRAP))
                .put("publicKeyDerBase64", Base64.encodeToString(pubDer, Base64.NO_WRAP))
                .put("createdAt", Instant.now().toString())
            keyFile.writeText(json.toString(2), Charsets.UTF_8)
        }
    }

    fun buildSignedManifest(hardware: AndroidHardwareReport): JSONObject {
        val payload = JSONObject()
            .put("udcaVersion", "1.1.0")
            .put("nodeId", nodeId)
            .put("displayName", "SoSC Android Node (${Build.MANUFACTURER} ${Build.MODEL})")
            .put("domain", "mobile")
            .put("osClass", "android")
            .put("cpuArch", mapAndroidAbiToUdcaArch())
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
        contendedResources: JSONArray = JSONArray()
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
            .put("displayName", "SoSC Android Node (${Build.MANUFACTURER} ${Build.MODEL})")
            .put("sequenceNumber", sequence.incrementAndGet())
            .put("capturedAt", Instant.now().toString())
            .put("operatingMode", "hybrid")
            .put("health", health)
            .put("workload", workload)
            .put("capabilities", caps)
            .put("activeLeases", activeLeases)
            .put("contendedResources", contendedResources)
            .put("verifiedPeerIds", JSONArray())
            .put("publicKeyPem", publicKeyPem)

        return signCanonicalEnvelope(payload)
    }

    private fun signCanonicalEnvelope(payload: JSONObject): JSONObject {
        val canonical = canonicalizeJson(payload)
        val payloadBytes = canonical.toByteArray(Charsets.UTF_8)
        val signer = Ed25519Signer()
        signer.init(true, privateKey)
        signer.update(payloadBytes, 0, payloadBytes.size)
        val signature = signer.generateSignature()

        return JSONObject()
            .put("payload", payload)
            .put("signatureBase64", Base64.encodeToString(signature, Base64.NO_WRAP))
            .put("payloadSha256", sha256Hex(payloadBytes))
    }

    companion object {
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

        private fun sha256Hex(bytes: ByteArray): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
            return digest.joinToString("") { "%02x".format(it) }
        }

        private fun toPem(label: String, der: ByteArray): String {
            val b64 = Base64.encodeToString(der, Base64.NO_WRAP)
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
