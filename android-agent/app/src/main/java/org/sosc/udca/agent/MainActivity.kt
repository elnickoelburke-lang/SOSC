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
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import org.json.JSONObject

class MainActivity : AppCompatActivity() {

    private lateinit var identity: NodeIdentityManager
    private lateinit var hardwareInspector: HardwareCapabilityInspector
    private lateinit var permissionManager: AndroidPermissionManager
    private lateinit var usbInspector: UsbOtgDeviceInspector
    private lateinit var wirelessInspector: WirelessNfcTelemetryInspector
    private lateinit var deviceAdminInspector: DeviceAdminInspector
    private lateinit var peerTrustStore: AndroidPeerTrustStore
    private lateinit var resourceArbitrator: AndroidResourceArbitrator
    private lateinit var localNodeServer: UdcaLocalNodeServer
    private lateinit var webView: WebView
    private lateinit var urlInput: EditText
    private lateinit var statusLine: TextView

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

        updateStatusLine()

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
            storageFile = java.io.File(applicationContext.filesDir, "udca_arbitration_state.json")
        )
        localNodeServer = UdcaLocalNodeServer(
            port = localPort,
            identity = identity,
            hardwareProvider = { hardwareInspector.inspectLiveHardware() },
            resourceArbitrator = resourceArbitrator,
            peerTrustStore = peerTrustStore,
            deviceAdminProvider = { deviceAdminInspector.inspect() }
        )
        localNodeServer.start()

        ContextCompat.registerReceiver(
            this,
            usbPermissionReceiver,
            IntentFilter(UsbOtgDeviceInspector.ACTION_USB_PERMISSION),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )

        val prefs = getSharedPreferences("sosc_agent_prefs", Context.MODE_PRIVATE)
        val savedUrl = prefs.getString("console_url", "http://127.0.0.1:$localPort/api/v1/android/hardware")!!

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            setBackgroundColor(0xFFFFFFFF.toInt())
        }

        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(16, 16, 16, 12)
        }

        urlInput = EditText(this).apply {
            setText(savedUrl)
            hint = "https://your-sosc-console-url"
            textSize = 13f
            isSingleLine = true
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }

        val connectBtn = Button(this).apply {
            text = "Open"
            setOnClickListener {
                val target = urlInput.text.toString().trim()
                if (target.startsWith("http://") || target.startsWith("https://")) {
                    prefs.edit().putString("console_url", target).apply()
                    webView.loadUrl(target)
                }
            }
        }

        val permsBtn = Button(this).apply {
            text = "Perms"
            setOnClickListener {
                requestNativeCategoryPermissions("all")
            }
        }

        topBar.addView(urlInput)
        topBar.addView(connectBtn)
        topBar.addView(permsBtn)

        statusLine = TextView(this).apply {
            textSize = 11f
            setPadding(16, 0, 16, 10)
            setTextColor(0xFF334155.toInt())
        }

        webView = WebView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.setGeolocationEnabled(true)
            settings.mediaPlaybackRequiresUserGesture = false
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

        root.addView(topBar)
        root.addView(statusLine)
        root.addView(webView)
        setContentView(root)

        requestNativeCategoryPermissions("all")
        updateStatusLine()
        webView.loadUrl(savedUrl)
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
            .put("requestedPermissions", org.json.JSONArray(missing))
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
                .put("missingPermissions", org.json.JSONArray(missing))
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
        report.put("missingPermissions", org.json.JSONArray(missing))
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

    private fun updateStatusLine() {
        val hw = hardwareInspector.inspectLiveHardware()
        val ip = hw.rawJson.getJSONObject("device").getJSONArray("lanIpv4").let { arr ->
            if (arr.length() > 0) arr.getString(0) else "127.0.0.1"
        }
        statusLine.text = "UDCA v1.1 Node ${identity.nodeId} · LAN http://$ip:$localPort · ${hw.capabilityIds.size} HW caps"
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
