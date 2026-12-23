package org.sosc.udca.agent

import android.Manifest
import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Bundle
import android.view.ViewGroup
import android.webkit.GeolocationPermissions
import android.webkit.PermissionRequest
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

class MainActivity : AppCompatActivity() {

    private lateinit var identity: NodeIdentityManager
    private lateinit var hardwareInspector: HardwareCapabilityInspector
    private lateinit var permissionManager: AndroidPermissionManager
    private lateinit var usbInspector: UsbOtgDeviceInspector
    private lateinit var wirelessInspector: WirelessNfcTelemetryInspector
    private lateinit var deviceAdminInspector: DeviceAdminInspector
    private lateinit var peerTrustStore: AndroidPeerTrustStore
    private lateinit var resourceArbitrator: AndroidResourceArbitrator
    private lateinit var consoleBackend: AndroidAppConsoleBackend
    private lateinit var localNodeServer: UdcaLocalNodeServer
    private lateinit var webView: WebView

    private val localPort = 7474

    @Volatile
    private var activePermissionCategory: String = "all"
    private var pendingWebPermissionRequest: PermissionRequest? = null
    private var pendingGeoOrigin: String? = null
    private var pendingGeoCallback: GeolocationPermissions.Callback? = null

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        // Fulfill any pending WebView camera/microphone PermissionRequest
        val webReq = pendingWebPermissionRequest
        pendingWebPermissionRequest = null
        if (webReq != null) {
            val grantedResources = webReq.resources.filter { res ->
                when (res) {
                    PermissionRequest.RESOURCE_VIDEO_CAPTURE -> permissionManager.isCategoryGranted("camera")
                    PermissionRequest.RESOURCE_AUDIO_CAPTURE -> permissionManager.isCategoryGranted("audio")
                    else -> true
                }
            }.toTypedArray()
            if (grantedResources.isNotEmpty()) {
                webReq.grant(grantedResources)
            } else {
                webReq.deny()
            }
        }

        // Fulfill any pending WebView Geolocation prompt
        val geoCb = pendingGeoCallback
        val geoOrigin = pendingGeoOrigin
        pendingGeoCallback = null
        pendingGeoOrigin = null
        if (geoCb != null && geoOrigin != null) {
            geoCb.invoke(geoOrigin, permissionManager.isCategoryGranted("location_wifi"), false)
        }

        val resultJson = JSONObject()
            .put("category", activePermissionCategory)
            .put("allGranted", results.values.all { it })
            .put("snapshot", permissionManager.getPermissionsSnapshotJson())
        dispatchPermissionEventToWebView(resultJson)
    }

    private val usbPermissionReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != UsbOtgDeviceInspector.ACTION_USB_PERMISSION) return
            val granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)
            @Suppress("DEPRECATION")
            val device: UsbDevice? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
            } else {
                intent.getParcelableExtra(UsbManager.EXTRA_DEVICE)
            }
            val payload = JSONObject()
                .put("category", "usb")
                .put("allGranted", granted)
                .put("deviceName", device?.deviceName ?: JSONObject.NULL)
                .put("snapshot", permissionManager.getPermissionsSnapshotJson())
            dispatchPermissionEventToWebView(payload)
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        identity = NodeIdentityManager(applicationContext)
        hardwareInspector = HardwareCapabilityInspector(applicationContext)
        permissionManager = AndroidPermissionManager(applicationContext)
        usbInspector = UsbOtgDeviceInspector(applicationContext)
        wirelessInspector = WirelessNfcTelemetryInspector(applicationContext)
        deviceAdminInspector = DeviceAdminInspector(applicationContext)
        peerTrustStore = AndroidPeerTrustStore(applicationContext)
        resourceArbitrator = AndroidResourceArbitrator(
            localNodeId = identity.nodeId,
            storageFile = File(applicationContext.filesDir, "udca_arbitration_state.json")
        )
        consoleBackend = AndroidAppConsoleBackend(
            identity = identity,
            resourceArbitrator = resourceArbitrator,
            peerTrustStore = peerTrustStore,
            deviceAdminProvider = { deviceAdminInspector.inspect() },
            storageFile = File(applicationContext.filesDir, "sosc_console_state.json")
        )
        localNodeServer = UdcaLocalNodeServer(
            port = localPort,
            identity = identity,
            hardwareProvider = { hardwareInspector.inspectLiveHardware() },
            resourceArbitrator = resourceArbitrator,
            peerTrustStore = peerTrustStore,
            deviceAdminProvider = { deviceAdminInspector.inspect() },
            consoleBackend = consoleBackend,
            staticAssetProvider = { path -> loadBundledWebAsset(path) }
        )
        localNodeServer.start()

        ContextCompat.registerReceiver(
            this,
            usbPermissionReceiver,
            IntentFilter(UsbOtgDeviceInspector.ACTION_USB_PERMISSION),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )

        val container = FrameLayout(this).apply {
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            setBackgroundColor(0xFFFFFFFF.toInt())
        }

        // Respect Android system status/navigation bar insets so UI never overlaps clock or gesture bar
        ViewCompat.setOnApplyWindowInsetsListener(container) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        webView = WebView(this).apply {
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.setGeolocationEnabled(true)
            settings.mediaPlaybackRequiresUserGesture = false
            settings.useWideViewPort = true
            settings.loadWithOverviewMode = true
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                    return false
                }
            }
            webChromeClient = object : WebChromeClient() {
                override fun onPermissionRequest(request: PermissionRequest?) {
                    if (request == null) return
                    runOnUiThread {
                        val needed = mutableListOf<String>()
                        for (res in request.resources) {
                            if (res == PermissionRequest.RESOURCE_VIDEO_CAPTURE && !permissionManager.isCategoryGranted("camera")) {
                                needed.add(Manifest.permission.CAMERA)
                            }
                            if (res == PermissionRequest.RESOURCE_AUDIO_CAPTURE && !permissionManager.isCategoryGranted("audio")) {
                                needed.add(Manifest.permission.RECORD_AUDIO)
                            }
                        }
                        if (needed.isEmpty()) {
                            request.grant(request.resources)
                        } else {
                            pendingWebPermissionRequest = request
                            activePermissionCategory = "camera_audio"
                            permissionLauncher.launch(needed.distinct().toTypedArray())
                        }
                    }
                }

                override fun onGeolocationPermissionsShowPrompt(
                    origin: String?,
                    callback: GeolocationPermissions.Callback?
                ) {
                    if (origin == null || callback == null) return
                    runOnUiThread {
                        val missing = permissionManager.missingPermissionsForCategory("location_wifi")
                        if (missing.isEmpty()) {
                            callback.invoke(origin, true, false)
                        } else {
                            pendingGeoOrigin = origin
                            pendingGeoCallback = callback
                            activePermissionCategory = "location_wifi"
                            permissionLauncher.launch(missing.toTypedArray())
                        }
                    }
                }
            }
            addJavascriptInterface(
                SoscJsHardwareBridge(
                    identity = identity,
                    hardwareInspector = hardwareInspector,
                    resourceArbitrator = resourceArbitrator,
                    peerTrustStore = peerTrustStore,
                    localServerPort = localPort,
                    permissionManager = permissionManager,
                    onRequestPermissionCategory = { category -> requestNativeCategoryPermissions(category) },
                    onScanNativeBluetooth = { scanNativeBluetoothWithPermissions() },
                    onScanNativeUsb = { mode -> scanNativeUsbWithPermissions(mode) },
                    onScanNativeMedia = { scanNativeMediaWithPermissions() }
                ),
                "SoSCNativeAndroid"
            )
        }

        container.addView(webView)
        setContentView(container)

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (::webView.isInitialized && webView.canGoBack()) {
                    webView.goBack()
                } else {
                    isEnabled = false
                    onBackPressedDispatcher.onBackPressed()
                }
            }
        })

        // Launch the full bundled SoSC app directly from the embedded on-device server
        webView.loadUrl("http://127.0.0.1:$localPort/")

        // Ask Android runtime permissions cleanly on startup
        requestNativeCategoryPermissions("all")
    }

    private fun loadBundledWebAsset(rawPath: String): Pair<String, ByteArray>? {
        val clean = rawPath
            .substringBefore("?")
            .removePrefix("/")
            .ifBlank { "index.html" }
        if (clean.contains("..")) return null

        val assetPath = "web/$clean"
        return try {
            val bytes = assets.open(assetPath).use { it.readBytes() }
            mimeTypeForPath(clean) to bytes
        } catch (_: Exception) {
            null
        }
    }

    private fun mimeTypeForPath(path: String): String {
        val lower = path.lowercase()
        return when {
            lower.endsWith(".html") -> "text/html; charset=utf-8"
            lower.endsWith(".js") || lower.endsWith(".mjs") -> "application/javascript; charset=utf-8"
            lower.endsWith(".css") -> "text/css; charset=utf-8"
            lower.endsWith(".json") -> "application/json; charset=utf-8"
            lower.endsWith(".svg") -> "image/svg+xml"
            lower.endsWith(".png") -> "image/png"
            lower.endsWith(".jpg") || lower.endsWith(".jpeg") -> "image/jpeg"
            lower.endsWith(".webp") -> "image/webp"
            lower.endsWith(".ico") -> "image/x-icon"
            lower.endsWith(".woff2") -> "font/woff2"
            lower.endsWith(".woff") -> "font/woff"
            else -> "application/octet-stream"
        }
    }

    private fun requestNativeCategoryPermissions(category: String): JSONObject {
        val normalized = category.trim().lowercase()
        if (normalized == "usb" || normalized == "serial" || normalized == "web_serial" || normalized == "hid" || normalized == "web_hid") {
            val usbRes = usbInspector.requestPermissionsForAttachedDevices(normalized)
            return JSONObject()
                .put("category", normalized)
                .put("prompted", usbRes.optInt("promptedCount", 0) > 0)
                .put("usb", usbRes)
                .put("snapshot", permissionManager.getPermissionsSnapshotJson())
        }

        val missing = permissionManager.missingPermissionsForCategory(normalized)
        if (missing.isNotEmpty()) {
            activePermissionCategory = normalized
            runOnUiThread {
                permissionLauncher.launch(missing.toTypedArray())
            }
        }
        return JSONObject()
            .put("category", normalized)
            .put("prompted", missing.isNotEmpty())
            .put("alreadyGranted", missing.isEmpty())
            .put("requestedPermissions", JSONArray(missing))
            .put("snapshot", permissionManager.getPermissionsSnapshotJson())
    }

    private fun scanNativeBluetoothWithPermissions(): JSONObject {
        val missing = permissionManager.missingPermissionsForCategory("bluetooth")
        if (missing.isNotEmpty()) {
            activePermissionCategory = "bluetooth"
            runOnUiThread {
                permissionLauncher.launch(missing.toTypedArray())
            }
            return JSONObject()
                .put("permissionPrompted", true)
                .put("missingPermissions", JSONArray(missing))
                .put("message", "Android Bluetooth permission dialog opened. Tap Allow, then scan again.")
        }
        val bt = wirelessInspector.inspectAll().optJSONObject("bluetooth") ?: JSONObject()
        bt.put("permissionPrompted", false)
        return bt
    }

    private fun scanNativeUsbWithPermissions(filterMode: String): JSONObject {
        val req = usbInspector.requestPermissionsForAttachedDevices(filterMode)
        req.put("descriptors", usbInspector.inspectAttachedUsbDevices())
        return req
    }

    private fun scanNativeMediaWithPermissions(): JSONObject {
        val missing = permissionManager.missingPermissionsForCategory("camera_audio")
        if (missing.isNotEmpty()) {
            activePermissionCategory = "camera_audio"
            runOnUiThread {
                permissionLauncher.launch(missing.toTypedArray())
            }
        }
        val report = permissionManager.inspectNativeCamerasAndAudioJson()
        report.put("permissionPrompted", missing.isNotEmpty())
        report.put("missingPermissions", JSONArray(missing))
        return report
    }

    private fun dispatchPermissionEventToWebView(payload: JSONObject) {
        val encoded = JSONObject.quote(payload.toString())
        runOnUiThread {
            if (::webView.isInitialized) {
                webView.evaluateJavascript(
                    "window.dispatchEvent(new CustomEvent('sosc:android-permission-result', { detail: JSON.parse($encoded) }));",
                    null
                )
            }
        }
    }

    override fun onDestroy() {
        try {
            unregisterReceiver(usbPermissionReceiver)
        } catch (_: Exception) {
        }
        localNodeServer.stop()
        super.onDestroy()
    }
}
