package com.maxengineering.maxipfinder

import android.annotation.SuppressLint
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.WindowInsets
import android.webkit.JavascriptInterface
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.Toast
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : Activity() {
    private lateinit var webView: WebView
    private lateinit var engine: ScannerEngine

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        engine = ScannerEngine(applicationContext)

        val root = FrameLayout(this)
        root.setBackgroundColor(Color.parseColor("#0F1419"))
        root.setOnApplyWindowInsetsListener { v, insets ->
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            } else {
                @Suppress("DEPRECATION")
                v.setPadding(
                    insets.systemWindowInsetLeft,
                    insets.systemWindowInsetTop,
                    insets.systemWindowInsetRight,
                    insets.systemWindowInsetBottom,
                )
            }
            insets
        }

        webView = WebView(this)
        webView.setBackgroundColor(Color.parseColor("#0F1419"))
        with(webView.settings) {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = true
            allowContentAccess = false
            cacheMode = WebSettings.LOAD_NO_CACHE
            builtInZoomControls = false
            displayZoomControls = false
        }
        webView.webViewClient = WebViewClient()
        webView.addJavascriptInterface(AndroidBridge(), "AndroidBridge")
        root.addView(
            webView,
            FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT,
            )
        )
        setContentView(root)
        webView.loadUrl("file:///android_asset/index.html")
    }

    @Deprecated("Deprecated in Java")
    override fun onBackPressed() {
        webView.evaluateJavascript("window.__handleAndroidBack ? window.__handleAndroidBack() : false") { result ->
            if (result != "true") {
                runOnUiThread {
                    @Suppress("DEPRECATION")
                    super.onBackPressed()
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        if (::webView.isInitialized) {
            webView.evaluateJavascript("if(window.__refreshAdapters){window.__refreshAdapters();}", null)
        }
    }

    override fun onDestroy() {
        engine.stop()
        super.onDestroy()
    }

    inner class AndroidBridge {
        @JavascriptInterface fun getAppInfo(): String = engine.getAppInfoJson()
        @JavascriptInterface fun getAdapters(): String = engine.getAdaptersJson()
        @JavascriptInterface fun getState(): String = engine.getStateJson()
        @JavascriptInterface fun getReference(): String = OuiDb.referenceJson().toString()
        @JavascriptInterface fun startScan(adapterId: String, mode: String, customRange: String): String =
            engine.startScan(adapterId, mode, customRange)
        @JavascriptInterface fun stopScan(): String { engine.stop(); return "{\"ok\":true}" }
        @JavascriptInterface fun clearDevices(): String { engine.clearDevices(); return "{\"ok\":true}" }
        @JavascriptInterface fun verifyDevice(key: String, adapterId: String): String =
            engine.startVerifyOne(key, adapterId)
        @JavascriptInterface fun verifyAll(adapterId: String): String = engine.startVerifyAll(adapterId)
        @JavascriptInterface fun setNote(key: String, note: String) { engine.setNote(key, note) }

        @JavascriptInterface
        fun copyText(text: String, label: String) {
            runOnUiThread {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                cm?.setPrimaryClip(ClipData.newPlainText(label, text))
                val shown = if (text.length > 36) text.take(36) + "…" else text
                Toast.makeText(this@MainActivity, "Copied $label: $shown", Toast.LENGTH_SHORT).show()
            }
        }

        @JavascriptInterface
        fun exportFile(kind: String): String {
            return try {
                val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
                val isJson = kind.equals("json", ignoreCase = true)
                val ext = if (isJson) "json" else "csv"
                val mime = if (isJson) "application/json" else "text/csv"
                val content = if (isJson) engine.exportJson() else engine.exportCsv()

                val dir = File(cacheDir, "exports").apply { mkdirs() }
                val file = File(dir, "max_ip_finder_$stamp.$ext")
                file.writeText(content, Charsets.UTF_8)

                val uri = Uri.parse("content://$packageName.exports/${file.name}")
                val share = Intent(Intent.ACTION_SEND).apply {
                    type = mime
                    putExtra(Intent.EXTRA_STREAM, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                runOnUiThread {
                    startActivity(Intent.createChooser(share, "Share $ext export"))
                }
                "{\"ok\":true}"
            } catch (e: Exception) {
                "{\"ok\":false,\"error\":\"${(e.message ?: "Export failed").replace("\"", "'")}\"}"
            }
        }

        @JavascriptInterface
        fun openUrl(url: String) {
            if (!url.startsWith("http://") && !url.startsWith("https://")) return
            runOnUiThread {
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                } catch (_: Exception) {
                    Toast.makeText(this@MainActivity, "No browser available", Toast.LENGTH_SHORT).show()
                }
            }
        }

        @JavascriptInterface
        @Suppress("DEPRECATION")
        fun setThemeBar(theme: String) {
            runOnUiThread {
                val light = theme == "light"
                val bg = Color.parseColor(if (light) "#F0F2F5" else "#0F1419")
                (window.decorView.findViewById<View>(android.R.id.content) as? FrameLayout)
                    ?.getChildAt(0)?.setBackgroundColor(bg)
                window.statusBarColor = bg
                window.navigationBarColor = bg
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    val mask = android.view.WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                        android.view.WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
                    window.insetsController?.setSystemBarsAppearance(if (light) mask else 0, mask)
                }
            }
        }
    }
}
