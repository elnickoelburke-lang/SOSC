package org.sosc.udca.agent

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.ViewGroup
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

class MainActivity : AppCompatActivity() {

    private lateinit var identity: NodeIdentityManager
    private lateinit var hardwareInspector: HardwareCapabilityInspector
    private lateinit var peerTrustStore: AndroidPeerTrustStore
    private lateinit var resourceArbitrator: AndroidResourceArbitrator
    private lateinit var localNodeServer: UdcaLocalNodeServer
    private lateinit var webView: WebView
    private lateinit var urlInput: EditText
    private lateinit var statusLine: TextView

    private val localPort = 7474

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) {
        updateStatusLine()
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        identity = NodeIdentityManager(applicationContext)
        hardwareInspector = HardwareCapabilityInspector(applicationContext)
        peerTrustStore = AndroidPeerTrustStore(applicationContext)
        resourceArbitrator = AndroidResourceArbitrator(
            localNodeId = identity.nodeId,
            storageFile = java.io.File(applicationContext.filesDir, "udca_arbitration_state.json")
        )
        localNodeServer = UdcaLocalNodeServer(
            localPort,
            identity,
            hardwareInspector,
            resourceArbitrator,
            peerTrustStore
        )
        localNodeServer.start()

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

        val hwBtn = Button(this).apply {
            text = "HW"
            setOnClickListener {
                webView.loadUrl("http://127.0.0.1:$localPort/api/v1/android/hardware")
            }
        }

        topBar.addView(urlInput)
        topBar.addView(connectBtn)
        topBar.addView(hwBtn)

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
            settings.mediaPlaybackRequiresUserGesture = false
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                    return false
                }
            }
            addJavascriptInterface(
                SoscJsHardwareBridge(identity, hardwareInspector, resourceArbitrator, peerTrustStore, localPort),
                "SoSCNativeAndroid"
            )
        }

        root.addView(topBar)
        root.addView(statusLine)
        root.addView(webView)
        setContentView(root)

        requestHardwarePermissions()
        updateStatusLine()
        webView.loadUrl(savedUrl)
    }

    private fun updateStatusLine() {
        val hw = hardwareInspector.inspectLiveHardware()
        val ip = hw.rawJson.getJSONObject("device").getJSONArray("lanIpv4").let { arr ->
            if (arr.length() > 0) arr.getString(0) else "127.0.0.1"
        }
        statusLine.text = "UDCA v1.1 Node ${identity.nodeId} · LAN http://$ip:$localPort · ${hw.capabilityIds.size} HW caps"
    }

    private fun requestHardwarePermissions() {
        val desired = mutableListOf(
            Manifest.permission.ACCESS_FINE_LOCATION,
            Manifest.permission.ACCESS_COARSE_LOCATION,
            Manifest.permission.CAMERA,
            Manifest.permission.RECORD_AUDIO,
            Manifest.permission.BODY_SENSORS,
            Manifest.permission.READ_PHONE_STATE
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            desired.add(Manifest.permission.BLUETOOTH_SCAN)
            desired.add(Manifest.permission.BLUETOOTH_CONNECT)
            desired.add(Manifest.permission.BLUETOOTH_ADVERTISE)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            desired.add(Manifest.permission.NEARBY_WIFI_DEVICES)
            desired.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        val missing = desired.filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isNotEmpty()) {
            permissionLauncher.launch(missing.toTypedArray())
        }
    }

    override fun onDestroy() {
        localNodeServer.stop()
        super.onDestroy()
    }
}
