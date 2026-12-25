package com.clipbridge.android

import android.Manifest
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.clipbridge.android.ble.ClipBridgeBleClient
import com.clipbridge.android.ble.ClipBridgeBleListener
import com.clipbridge.android.ble.ConnectionState
import com.clipbridge.android.ble.DiscoveredComputer
import com.clipbridge.android.databinding.ActivityMainBinding
import com.clipbridge.android.protocol.ClipBridgeCrypto
import com.clipbridge.android.storage.PskStore
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions

class MainActivity : AppCompatActivity(), ClipBridgeBleListener {

    private lateinit var binding: ActivityMainBinding
    private lateinit var pskStore: PskStore
    private lateinit var bleClient: ClipBridgeBleClient

    private var currentState: ConnectionState = ConnectionState.Unpaired
    private var lastDevices: List<DiscoveredComputer> = emptyList()
    private var lang: String = "en"
    private var pendingSharedTextAfterPermission: String? = null
    private lateinit var dialogs: MainActivityDialogs

    private val isZh: Boolean get() = lang == "zh"
    private fun tr(en: String, zh: String): String = if (isZh) zh else en

    private val bluetoothPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { results ->
            if (results.values.all { it }) {
                pendingSharedTextAfterPermission?.let { text ->
                    pendingSharedTextAfterPermission = null
                    bleClient.queueTextForAutoSend(text)
                }
                bleClient.startScan(autoConnectLast = true)
            } else {
                Toast.makeText(
                    this,
                    tr(
                        "Bluetooth scan & connect permissions are required to discover your Windows PC.",
                        "需要蓝牙扫描与连接权限才能发现 Windows 电脑"
                    ),
                    Toast.LENGTH_LONG
                ).show()
            }
        }

    private val qrScannerLauncher = registerForActivityResult(ScanContract()) { result ->
        val contents = result.contents
        if (!contents.isNullOrBlank()) {
            applyPairingInput(contents)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        binding.tvSubtitle.contentDescription = "ClipBridge ${BuildConfig.VERSION_NAME}"

        val prefs = getSharedPreferences("cb_ui_prefs", Context.MODE_PRIVATE)
        lang = if (prefs.getString("lang", "en") == "zh") "zh" else "en"

        pskStore = PskStore(this)
        bleClient = ClipBridgeBleClient(this, this)
        bleClient.setLanguage(isZh)
        dialogs = MainActivityDialogs(this, binding, bleClient, pskStore, { isZh }, ::tr)

        setupClicks()
        applyLanguage()

        val savedPsk = pskStore.loadPsk()
        bleClient.setPsk(savedPsk, pskStore.getLastDeviceAddress())
        if (savedPsk != null && hasBlePermissions()) {
            bleClient.startScan(autoConnectLast = true)
        }

        handleIncomingIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onDestroy() {
        bleClient.destroy()
        super.onDestroy()
    }

    private fun applyLanguage() {
        binding.btnLangToggle.text = if (isZh) "EN" else "中文"
        binding.tvSubtitle.text = tr("Offline Encrypted BLE Clipboard", "离线蓝牙加密剪贴板")
        binding.btnScanBle.text = tr("Scan & Connect", "扫描并连接")
        binding.btnDisconnect.text = tr("Disconnect", "断开")
        binding.tvSendTitle.text = tr("Send Clipboard to Windows", "发送剪贴板到 Windows")
        binding.btnSendClipboard.text = tr("Encrypt & Send Clipboard", "一键加密发送当前剪贴板")
        binding.tvShareHint.text = tr(
            "Tip: Select text in any app and tap Share → ClipBridge to send directly.",
            "提示：在任意 App 中选中文字点「分享 → ClipBridge」也能直接发送。"
        )
        binding.tilCustomText.hint = tr(
            "Or type / paste text to send (max 64 KiB)",
            "或直接在此输入 / 粘贴文字发送（最大 64 KiB）"
        )
        binding.btnSendCustom.text = tr("Send Text Above", "发送上方输入框内容")
        binding.tvDevicesTitle.text = tr("Nearby Paired Computers", "附近的已配对电脑")
        binding.tvPairingTitle.text = tr("Offline Pairing", "离线配对管理")
        binding.btnScanQr.text = tr("Scan QR Code", "扫电脑二维码")
        binding.btnManualPair.text = tr("Enter Code", "手动输入配对码")
        binding.btnUnpair.text = tr("Unpair & Clear Key", "解除当前配对并清除密钥")

        val fp = bleClient.currentFingerprint
        binding.tvFingerprint.text = if (fp != null) tr("Key: $fp", "指纹：$fp") else tr("Unpaired", "未配对")

        when (val state = currentState) {
            is ConnectionState.Unpaired -> {
                binding.tvStatusTitle.text = tr("Not Paired Yet", "尚未配对电脑")
                binding.tvStatusDetail.text = tr(
                    "Scan the QR code on Windows ClipBridge to complete offline pairing.",
                    "请先扫描 Windows 端二维码完成一次离线配对。"
                )
            }
            is ConnectionState.Authenticated -> {
                binding.tvStatusTitle.text = tr("Connected · Encrypted", "已连接 · 加密就绪")
                binding.tvStatusDetail.text = tr(
                    "Encrypted BLE channel ready (P-256 + AES-256-GCM).",
                    "离线蓝牙端到端加密通道已就绪（P-256 + AES-256-GCM）。"
                )
            }
            is ConnectionState.Scanning -> {
                binding.tvStatusTitle.text = tr("Scanning for paired computers...", "正在扫描已配对电脑...")
                binding.tvStatusDetail.text = tr(
                    "Make sure Windows ClipBridge is actively advertising.",
                    "请确认 Windows 端 ClipBridge 已开启蓝牙接收。"
                )
            }
            is ConnectionState.Connecting -> {
                binding.tvStatusTitle.text = tr("Connecting...", "正在连接...")
                binding.tvStatusDetail.text = tr(
                    "Make sure Windows ClipBridge is actively advertising.",
                    "请确认 Windows 端 ClipBridge 已开启蓝牙接收。"
                )
            }
            is ConnectionState.Authenticating -> {
                binding.tvStatusTitle.text = tr("Authenticating...", "正在安全认证...")
                binding.tvStatusDetail.text = tr(
                    "Make sure Windows ClipBridge is actively advertising.",
                    "请确认 Windows 端 ClipBridge 已开启蓝牙接收。"
                )
            }
            is ConnectionState.SecurityBlocked -> {
                binding.tvStatusTitle.text = tr("Suspicious device blocked", "已拦截可疑设备")
                binding.tvStatusDetail.text = state.reason
            }
            is ConnectionState.Disconnected -> {
                binding.tvStatusTitle.text = if (fp != null) tr("Paired ($fp)", "已配对（$fp）") else tr("Disconnected", "未连接")
                binding.tvStatusDetail.text = tr(
                    "Make sure Windows ClipBridge is actively advertising.",
                    "请确认 Windows 端 ClipBridge 已开启蓝牙接收。"
                )
            }
        }
        renderDevices(lastDevices)
    }

    private fun setupClicks() {
        binding.btnLangToggle.setOnClickListener {
            lang = if (isZh) "en" else "zh"
            getSharedPreferences("cb_ui_prefs", Context.MODE_PRIVATE)
                .edit()
                .putString("lang", lang)
                .apply()
            bleClient.setLanguage(isZh)
            applyLanguage()
        }

        binding.btnScanQr.setOnClickListener {
            val opts = ScanOptions().apply {
                setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                setPrompt(tr("Point at the ClipBridge QR code on Windows", "请对准 Windows 端 ClipBridge 二维码"))
                setBeepEnabled(false)
                setOrientationLocked(false)
            }
            qrScannerLauncher.launch(opts)
        }

        binding.btnManualPair.setOnClickListener {
            showManualPairDialog()
        }

        binding.btnScanBle.setOnClickListener {
            if (!bleClient.isPaired) {
                Toast.makeText(
                    this,
                    tr("Please scan QR or enter a pairing code first.", "请先扫码或输入配对码完成配对"),
                    Toast.LENGTH_SHORT
                ).show()
                return@setOnClickListener
            }
            ensureBlePermissionsThenScan()
        }

        binding.btnDisconnect.setOnClickListener {
            bleClient.disconnect()
        }

        binding.btnSendClipboard.setOnClickListener {
            val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clip = clipboard.primaryClip
            val text = if (clip != null && clip.itemCount > 0) {
                clip.getItemAt(0).coerceToText(this)?.toString().orEmpty()
            } else {
                ""
            }
            if (text.isEmpty()) {
                Toast.makeText(this, tr("Clipboard has no text.", "当前系统剪贴板里没有文本"), Toast.LENGTH_SHORT).show()
            } else {
                bleClient.sendText(text)
            }
        }

        binding.btnSendCustom.setOnClickListener {
            val text = binding.etCustomText.text?.toString().orEmpty()
            if (text.isEmpty()) {
                Toast.makeText(this, tr("Enter text to send first.", "请先在输入框填写要发送的文字"), Toast.LENGTH_SHORT).show()
            } else {
                bleClient.sendText(text)
            }
        }

        binding.btnUnpair.setOnClickListener {
            MaterialAlertDialogBuilder(this)
                .setTitle(tr("Unpair Device", "解除配对"))
                .setMessage(
                    tr(
                        "Clear the saved offline pairing key? You will need to scan the QR code again to reconnect.",
                        "确定清除当前保存的离线配对密钥吗？清除后需要重新扫码才能连接电脑。"
                    )
                )
                .setNegativeButton(tr("Cancel", "取消"), null)
                .setPositiveButton(tr("Unpair", "确定解除")) { _, _ ->
                    pskStore.clearAll()
                    bleClient.setPsk(null)
                    renderDevices(emptyList())
                }
                .show()
        }
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent == null) return
        when (intent.action) {
            Intent.ACTION_VIEW -> {
                val uri = intent.data?.toString()
                if (!uri.isNullOrBlank() && uri.startsWith("cb2:", ignoreCase = true)) {
                    try {
                        val key = ClipBridgeCrypto.parsePairingInput(uri)
                        val fingerprint = ClipBridgeCrypto.deriveBleProfile(key).keyFingerprint
                        MaterialAlertDialogBuilder(this)
                            .setTitle(tr("Confirm pairing key", "确认替换配对密钥"))
                            .setMessage(tr("Target key fingerprint: $fingerprint\nSave this pairing key?", "目标密钥指纹：$fingerprint\n确定保存并替换为该配对密钥吗？"))
                            .setNegativeButton(tr("Cancel", "取消"), null)
                            .setPositiveButton(tr("Save key", "保存密钥")) { _, _ -> applyPairingInput(uri) }
                            .show()
                    } catch (e: Exception) {
                        MaterialAlertDialogBuilder(this).setTitle(tr("Invalid pairing link", "配对链接无效"))
                            .setMessage(e.message).setPositiveButton(tr("OK", "知道了"), null).show()
                    }
                }
            }
            Intent.ACTION_SEND -> {
                if (intent.type?.startsWith("text/plain", ignoreCase = true) == true) {
                    val sharedText = intent.getStringExtra(Intent.EXTRA_TEXT)
                    if (!sharedText.isNullOrEmpty()) {
                        binding.etCustomText.setText(sharedText)
                        if (bleClient.isPaired) {
                            Toast.makeText(
                                this,
                                tr("Shared text received; connecting to encrypt & send...", "已收到分享文本，正在连接电脑加密发送..."),
                                Toast.LENGTH_SHORT
                            ).show()
                            if (hasBlePermissions()) {
                                bleClient.queueTextForAutoSend(sharedText)
                            } else {
                                pendingSharedTextAfterPermission = sharedText
                                ensureBlePermissionsThenScan()
                            }
                        } else {
                            Toast.makeText(
                                this,
                                tr("Please pair with your Windows PC first.", "请先扫码配对 Windows 电脑后再发送"),
                                Toast.LENGTH_LONG
                            ).show()
                        }
                    }
                }
            }
        }
    }

    private fun showManualPairDialog() {
        val input = EditText(this).apply {
            hint = tr("Paste XXXX-XXXX-... or cb2://pair/...", "粘贴 XXXX-XXXX-... 或 cb2://pair/...")
            setSingleLine(false)
            maxLines = 3
        }
        val pad = (20 * resources.displayMetrics.density).toInt()
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(pad, pad / 2, pad, 0)
            addView(input)
        }
        MaterialAlertDialogBuilder(this)
            .setTitle(tr("Enter Offline Pairing Code", "手动输入离线配对码"))
            .setMessage(tr("Paste the pairing code shown on Windows ClipBridge:", "复制 Windows 端右侧显示的配对码粘贴到下方："))
            .setView(container)
            .setNegativeButton(tr("Cancel", "取消"), null)
            .setPositiveButton(tr("Save & Pair", "保存并配对")) { _, _ ->
                applyPairingInput(input.text?.toString().orEmpty())
            }
            .show()
    }

    private fun applyPairingInput(raw: String) {
        try {
            val parsedPsk = ClipBridgeCrypto.parsePairingInput(raw)
            pskStore.savePsk(parsedPsk)
            pskStore.clearLastDevice()
            bleClient.setPsk(parsedPsk, null)
            Toast.makeText(
                this,
                tr("Paired offline (Key ${bleClient.currentFingerprint})", "离线配对成功（指纹 ${bleClient.currentFingerprint}）"),
                Toast.LENGTH_SHORT
            ).show()
            ensureBlePermissionsThenScan()
        } catch (e: Exception) {
            MaterialAlertDialogBuilder(this)
                .setTitle(tr("Invalid Pairing Code", "配对码无效"))
                .setMessage(e.message ?: tr("Unable to parse pairing code.", "无法解析该配对码"))
                .setPositiveButton(tr("OK", "知道了"), null)
                .show()
        }
    }

    private fun requiredBlePermissions(): Array<String> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            arrayOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT
            )
        } else {
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }
    }

    private fun hasBlePermissions(): Boolean {
        return requiredBlePermissions().all {
            ContextCompat.checkSelfPermission(this, it) == PackageManager.PERMISSION_GRANTED
        }
    }

    private fun ensureBlePermissionsThenScan() {
        if (hasBlePermissions()) {
            bleClient.startScan(autoConnectLast = true)
        } else {
            bluetoothPermissionLauncher.launch(requiredBlePermissions())
        }
    }

    override fun onStateChanged(state: ConnectionState, statusText: String, detailText: String) {
        currentState = state
        binding.tvStatusTitle.text = statusText
        binding.tvStatusDetail.text = detailText.ifBlank {
            when (state) {
                is ConnectionState.Authenticated -> tr(
                    "Encrypted BLE channel ready (P-256 + AES-256-GCM).",
                    "离线蓝牙端到端加密通道已就绪（P-256 + AES-256-GCM）。"
                )
                is ConnectionState.Unpaired -> tr(
                    "Not paired yet. Tap Scan QR Code below to pair offline.",
                    "尚未配对，点击下方“扫电脑二维码”完成一次离线配对。"
                )
                else -> tr(
                    "Make sure Windows ClipBridge is actively advertising.",
                    "请确认 Windows 端 ClipBridge 已开启蓝牙接收。"
                )
            }
        }

        val badgeColor = when (state) {
            is ConnectionState.Authenticated -> ContextCompat.getColor(this, R.color.cb_green)
            is ConnectionState.SecurityBlocked -> ContextCompat.getColor(this, R.color.cb_red)
            is ConnectionState.Scanning,
            is ConnectionState.Connecting,
            is ConnectionState.Authenticating -> ContextCompat.getColor(this, R.color.cb_blue)
            else -> ContextCompat.getColor(this, R.color.cb_amber)
        }
        binding.statusIndicator.setBackgroundColor(badgeColor)

        val fp = bleClient.currentFingerprint
        binding.tvFingerprint.text = if (fp != null) tr("Key: $fp", "指纹：$fp") else tr("Unpaired", "未配对")
        binding.btnUnpair.visibility = if (bleClient.isPaired) View.VISIBLE else View.GONE

        val isAuthenticated = state is ConnectionState.Authenticated
        binding.btnSendClipboard.isEnabled = isAuthenticated
        binding.btnSendCustom.isEnabled = isAuthenticated
        binding.btnDisconnect.visibility = if (
            state is ConnectionState.Authenticated ||
            state is ConnectionState.Connecting ||
            state is ConnectionState.Authenticating
        ) View.VISIBLE else View.GONE

        if (state is ConnectionState.Authenticated) {
            binding.progressSend.visibility = View.GONE
            bleClient.connectedDeviceAddress?.let { addr ->
                pskStore.saveLastDevice(addr, state.deviceName)
            }
        }
    }

    override fun onDevicesUpdated(devices: List<DiscoveredComputer>) {
        renderDevices(devices)
    }

    override fun onSendProgress(isSending: Boolean, progressPercent: Int, message: String) {
        binding.tvStatusDetail.text = message
        binding.progressSend.visibility = if (isSending) View.VISIBLE else View.GONE
        binding.progressSend.progress = progressPercent
        val ready = currentState is ConnectionState.Authenticated && !isSending
        binding.btnSendClipboard.isEnabled = ready
        binding.btnSendCustom.isEnabled = ready
    }

    private fun renderDevices(devices: List<DiscoveredComputer>) {
        lastDevices = devices
        dialogs.render(devices)
    }

}
