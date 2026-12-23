package org.sosc.udca.agent.secureelement

import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.se.omapi.SEService
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Manages the Android Open Mobile API (OMAPI) SEService lifecycle and checks
 * Android 11+ hardware feature flags for UICC and eSE support dynamically.
 */
@SuppressLint("NewApi")
class OmapiManager(private val context: Context) {

    @Volatile
    private var seService: SEService? = null

    private val executor = Executors.newSingleThreadExecutor()

    data class OmapiPlatformSupport(
        val apiLevel: Int,
        val omapiAvailable: Boolean,
        val uiccFeatureDeclared: Boolean,
        val eseFeatureDeclared: Boolean,
        val serviceConnected: Boolean,
        val note: String
    )

    fun checkPlatformSupport(): OmapiPlatformSupport {
        val pm = context.packageManager
        val omapiAvailable = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        val uiccDeclared = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            pm.hasSystemFeature(PackageManager.FEATURE_SE_OMAPI_UICC)
        } else {
            omapiAvailable
        }
        val eseDeclared = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            pm.hasSystemFeature(PackageManager.FEATURE_SE_OMAPI_ESE)
        } else {
            false
        }
        val connected = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            seService?.isConnected == true
        } else {
            false
        }
        val note = when {
            !omapiAvailable -> "Android API ${Build.VERSION.SDK_INT} does not support android.se.omapi (requires API 28+)."
            !uiccDeclared && !eseDeclared -> "Device does not advertise OMAPI UICC/eSE system features."
            else -> "Android OMAPI runtime supported (UICC=$uiccDeclared, eSE=$eseDeclared)."
        }
        return OmapiPlatformSupport(
            apiLevel = Build.VERSION.SDK_INT,
            omapiAvailable = omapiAvailable,
            uiccFeatureDeclared = uiccDeclared,
            eseFeatureDeclared = eseDeclared,
            serviceConnected = connected,
            note = note
        )
    }

    @Synchronized
    fun connect(timeoutMs: Long = 3_000L): SEService? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            return null
        }
        val existing = seService
        if (existing != null && existing.isConnected) {
            return existing
        }

        val latch = CountDownLatch(1)
        val service = SEService(context.applicationContext, executor) {
            latch.countDown()
        }
        seService = service
        if (!service.isConnected) {
            latch.await(timeoutMs, TimeUnit.MILLISECONDS)
        }
        return if (service.isConnected) service else null
    }

    fun getConnectedService(): SEService? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return null
        val svc = seService
        return if (svc != null && svc.isConnected) svc else null
    }

    @Synchronized
    fun shutdown() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                seService?.shutdown()
            }
        } catch (_: Exception) {
            // Best-effort cleanup
        } finally {
            seService = null
        }
    }
}
