package com.clipbridge.android.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import com.clipbridge.android.protocol.ChunkCodec
import com.clipbridge.android.protocol.ChunkReassembler
import com.clipbridge.android.protocol.ClientSession
import com.clipbridge.android.protocol.ClientSessionEvent
import com.clipbridge.android.protocol.ClipBridgeCrypto
import com.clipbridge.android.protocol.DerivedBleProfile
import java.util.ArrayDeque
import java.util.UUID

/**
 * Pure Android BLE GATT transport layer delegating CBv2 handshake & encryption
 * to [ClientSession]. Includes single-shot automatic retry for Android GATT 133.
 */
@SuppressLint("MissingPermission")
class ClipBridgeBleClient(
    context: Context,
    internal val listener: ClipBridgeBleListener
) {
    private val context = context.applicationContext
    private val mainHandler = Handler(Looper.getMainLooper())
    private val bluetoothManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as BluetoothManager
    private val adapter: BluetoothAdapter? get() = bluetoothManager.adapter

    internal var session: ClientSession? = null
    internal var profile: DerivedBleProfile? = null
    private var preferredDeviceAddress: String? = null

    internal var isScanning = false
    private var isZh = false
    internal val discoveredMap = LinkedHashMap<String, DiscoveredComputer>()
    internal var gatt: BluetoothGatt? = null
    internal var lastConnectDevice: BluetoothDevice? = null
    internal var gatt133Retried = false
    internal var shouldAutoConnectCurrentScan = false
    internal var isAutoConnectingCached = false
    internal var connectedDeviceName: String = "Windows computer"
    internal var writeChar: BluetoothGattCharacteristic? = null
    internal var notifyChar: BluetoothGattCharacteristic? = null
    internal var negotiatedChunkBytes: Int = 20

    internal val writeQueue = ArrayDeque<ByteArray>()
    internal var writeInFlight = false
    internal var totalChunksForSend = 0
    internal var isSendingPayload = false
    private var nextMessageId = 1
    private val notifyReassembler = ChunkReassembler()
    private var queuedShareText: String? = null
    internal var gatt133RetryRunnable: Runnable? = null
    private val autoConnectFallbackRunnable = Runnable {
        if (gatt == null && isScanning && shouldAutoConnectCurrentScan && discoveredMap.size == 1) {
            // Windows rotates BLE RPAs periodically; fall back to the sole matching private-UUID computer.
            val only = discoveredMap.values.first()
            shouldAutoConnectCurrentScan = false
            connect(only.device, only.name, isAutoConnect = false)
        }
    }
    internal val mtuTimeoutRunnable = Runnable {
        val activeGatt = gatt ?: return@Runnable
        negotiatedChunkBytes = 20
        if (activeGatt.discoverServices()) return@Runnable
        closeGattOnly()
        emitState(
            ConnectionState.Disconnected,
            msg("Service discovery failed after MTU timeout", "MTU 协商超时后服务发现失败"),
            msg("Please reconnect.", "请重新连接。")
        )
    }
    internal val ackTimeoutRunnable = Runnable {
        if (isSendingPayload) {
            session?.cancelPendingAck()
            isSendingPayload = false
            listener.onSendProgress(
                false,
                0,
                msg("Clipboard acknowledgement timed out. Retry the transfer.", "等待电脑剪贴板确认超时，请重试。")
            )
        }
    }

    val currentFingerprint: String? get() = profile?.keyFingerprint
    val connectedDeviceAddress: String? get() = lastConnectDevice?.address
    val isPaired: Boolean get() = session != null && profile != null
    val isReadyToSend: Boolean
        get() = session?.isAuthenticated == true && gatt != null && writeChar != null && !isSendingPayload

    internal fun msg(en: String, zh: String): String = BleMessages.text(isZh, en, zh)

    internal fun clearPreferredDeviceAddress() {
        preferredDeviceAddress = null
    }

    internal fun armAckTimeout() {
        mainHandler.removeCallbacks(ackTimeoutRunnable)
        mainHandler.postDelayed(ackTimeoutRunnable, ACK_TIMEOUT_MS)
    }

    private val stopScanRunnable = Runnable {
        stopScanInternal()
        if (gatt == null && isPaired) {
            if (shouldAutoConnectCurrentScan && discoveredMap.size == 1) {
                val only = discoveredMap.values.first()
                shouldAutoConnectCurrentScan = false
                connect(only.device, only.name, isAutoConnect = false)
                return@Runnable
            }
            val text = msg(
                if (discoveredMap.isEmpty()) "No paired computer found. Check advertising and pairing codes."
                else "Select a computer below to establish an encrypted connection",
                if (discoveredMap.isEmpty()) "未发现已配对电脑，请确认电脑正在广播且配对码一致。"
                else "请选择下方电脑建立加密连接"
            )
            emitState(ConnectionState.Disconnected, text, "")
        }
    }

    fun setLanguage(isZh: Boolean) {
        this.isZh = isZh
        session?.isZh = isZh
    }

    fun setPsk(newPsk: ByteArray?, lastDeviceAddress: String? = null) {
        disconnect()
        session?.destroy()
        preferredDeviceAddress = lastDeviceAddress
        if (newPsk != null) {
            session = ClientSession(newPsk).also { it.isZh = isZh }
            profile = ClipBridgeCrypto.deriveBleProfile(newPsk)
            emitState(
                ConnectionState.Disconnected,
                msg("Paired (${profile?.keyFingerprint})", "已配对（${profile?.keyFingerprint}）"),
                msg("Tap Scan & Connect to find nearby Windows computers.", "点击「扫描并连接」寻找附近的 Windows 电脑。")
            )
        } else {
            session = null
            profile = null
            emitState(
                ConnectionState.Unpaired,
                msg("No computer paired", "尚未配对电脑"),
                msg("Scan the Windows QR code or enter the pairing code first.", "请先扫描 Windows 二维码或手动输入配对码。")
            )
        }
    }

    fun queueTextForAutoSend(text: String) {
        if (isReadyToSend) {
            sendText(text)
        } else {
            queuedShareText = text
            if (isPaired && gatt == null) {
                startScan(autoConnectLast = true)
            }
        }
    }

    fun startScan(autoConnectLast: Boolean = true) {
        shouldAutoConnectCurrentScan = autoConnectLast && (!preferredDeviceAddress.isNullOrBlank() || queuedShareText != null)
        val currentProfile = profile ?: run {
            emitState(
                ConnectionState.Unpaired,
                msg("No computer paired", "尚未配对电脑"),
                msg("Scan the computer QR code to pair first.", "请先扫描电脑二维码完成配对。")
            )
            return
        }
        val btAdapter = adapter
        if (btAdapter == null || !btAdapter.isEnabled) {
            emitState(
                ConnectionState.Disconnected,
                msg("Turn on Bluetooth first", "请先开启手机蓝牙"),
                msg("Turn on Bluetooth in system settings and retry.", "请在系统设置中开启蓝牙后重试。")
            )
            return
        }

        stopScanInternal()
        discoveredMap.clear()
        listener.onDevicesUpdated(emptyList())

        val scanner = btAdapter.bluetoothLeScanner ?: run {
            emitState(
                ConnectionState.Disconnected,
                msg("Bluetooth scanner unavailable", "蓝牙扫描器不可用"),
                msg("Enable Bluetooth and grant Nearby Devices permission.", "请开启蓝牙并授予附近设备权限。")
            )
            return
        }

        val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid(currentProfile.serviceUuid)).build()
        val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()

        isScanning = true
        emitState(
            ConnectionState.Scanning,
            msg("Scanning for paired computers...", "正在扫描已配对电脑..."),
            msg(
                "Matching only the current private BLE service (${currentProfile.keyFingerprint})",
                "仅匹配当前私密蓝牙服务（${currentProfile.keyFingerprint}）"
            )
        )
        scanner.startScan(listOf(filter), settings, scanCallback)
        mainHandler.postDelayed(stopScanRunnable, SCAN_TIMEOUT_MS)
    }

    fun connect(device: BluetoothDevice, displayName: String? = null, isAutoConnect: Boolean = false) {
        stopScanInternal()
        gatt133RetryRunnable?.let(mainHandler::removeCallbacks)
        gatt133RetryRunnable = null
        closeGattOnly()
        resetTransport()
        session?.reset()

        lastConnectDevice = device
        gatt133Retried = false
        shouldAutoConnectCurrentScan = false
        isAutoConnectingCached = isAutoConnect
        connectedDeviceName = displayName?.takeIf { it.isNotBlank() }
            ?: device.name?.takeIf { it.isNotBlank() }
            ?: msg("Windows computer (${device.address.takeLast(5)})", "Windows 电脑（${device.address.takeLast(5)}）")

        emitState(
            ConnectionState.Connecting(connectedDeviceName),
            msg("Connecting to $connectedDeviceName...", "正在连接 $connectedDeviceName..."),
            ""
        )
        gatt = device.connectGatt(context, false, gattCallback, BluetoothDevice.TRANSPORT_LE)
    }

    fun disconnect() {
        gatt133RetryRunnable?.let(mainHandler::removeCallbacks)
        gatt133RetryRunnable = null
        lastConnectDevice = null
        isAutoConnectingCached = false
        stopScanInternal()
        closeGattOnly()
        resetTransport()
        session?.reset()
        if (isPaired) {
            emitState(ConnectionState.Disconnected, msg("Bluetooth disconnected", "蓝牙连接已断开"), "")
        }
    }

    fun sendText(text: String) {
        val activeSession = session
        if (!isReadyToSend || activeSession == null) {
            listener.onSendProgress(
                false,
                0,
                msg("Secure channel is not ready. Connect and authenticate first.", "安全通道尚未就绪，请先连接并完成认证。")
            )
            return
        }
        try {
            val (_, frame) = activeSession.encryptClipboardText(text)
            mainHandler.removeCallbacks(ackTimeoutRunnable)
            val byteCount = text.toByteArray(Charsets.UTF_8).size
            isSendingPayload = true
            listener.onSendProgress(
                true,
                5,
                msg("Encrypting and sending $byteCount bytes (AES-256-GCM)...", "正在加密发送 $byteCount 字节（AES-256-GCM）...")
            )
            enqueueMessage(frame)
        } catch (e: Exception) {
            isSendingPayload = false
            listener.onSendProgress(false, 0, e.message ?: msg("Encrypted send failed", "加密发送失败"))
        }
    }

    private fun stopScanInternal() {
        mainHandler.removeCallbacks(stopScanRunnable)
        mainHandler.removeCallbacks(autoConnectFallbackRunnable)
        if (isScanning) {
            isScanning = false
            try {
                adapter?.bluetoothLeScanner?.stopScan(scanCallback)
            } catch (_: Exception) {
            }
        }
    }

    internal fun openGatt(device: BluetoothDevice) {
        gatt = device.connectGatt(context, false, gattCallback, BluetoothDevice.TRANSPORT_LE)
    }

    internal fun closeGattOnly() {
        writeChar = null
        notifyChar = null
        try {
            gatt?.disconnect()
            gatt?.close()
        } catch (_: Exception) {
        }
        gatt = null
    }

    internal fun resetTransport(preserveMtu: Boolean = false) {
        mainHandler.removeCallbacks(mtuTimeoutRunnable)
        mainHandler.removeCallbacks(ackTimeoutRunnable)
        mainHandler.removeCallbacks(autoConnectFallbackRunnable)
        gatt133RetryRunnable?.let(mainHandler::removeCallbacks)
        gatt133RetryRunnable = null
        if (!preserveMtu) {
            lastConnectDevice = null
            isAutoConnectingCached = false
        }
        writeQueue.clear()
        writeInFlight = false
        totalChunksForSend = 0
        isSendingPayload = false
        notifyReassembler.reset()
        if (!preserveMtu) negotiatedChunkBytes = 20
    }

    internal fun startMutualAuthHandshake() {
        val activeSession = session ?: return
        resetTransport(preserveMtu = true)
        emitState(
            ConnectionState.Authenticating,
            msg("Performing P-256 mutual authentication...", "正在进行 P-256 双向身份认证..."),
            ""
        )
        val hello = activeSession.beginHandshake()
        enqueueMessage(hello)
    }

    fun destroy() {
        disconnect()
        session?.destroy()
        session = null
        profile = null
        queuedShareText = null
        mainHandler.removeCallbacksAndMessages(null)
    }

    internal fun handleServerMessage(message: ByteArray) {
        val activeSession = session ?: return
        when (val event = activeSession.handleServerMessage(message)) {
            is ClientSessionEvent.SendClientFinish -> enqueueMessage(event.message)
            is ClientSessionEvent.Authenticated -> {
                isAutoConnectingCached = false
                lastConnectDevice?.address?.let { preferredDeviceAddress = it }
                emitState(
                    ConnectionState.Authenticated(connectedDeviceName, negotiatedChunkBytes),
                    msg("Mutual authentication succeeded", "双向认证成功"),
                    msg(
                        "Forward-secret session established (MTU chunks $negotiatedChunkBytes B). Clipboard is ready to send.",
                        "前向保密会话已建立（分片 $negotiatedChunkBytes B），可随时发送剪贴板。"
                    )
                )
                val pending = queuedShareText
                if (pending != null) {
                    queuedShareText = null
                    sendText(pending)
                }
            }
            is ClientSessionEvent.AckReceived -> {
                mainHandler.removeCallbacks(ackTimeoutRunnable)
                isSendingPayload = false
                if (event.clipboardWritten) {
                    listener.onSendProgress(
                        false,
                        100,
                        msg(
                            "Encrypted and written to the Windows clipboard (#${event.sequence})",
                            "已加密并写入 Windows 剪贴板（#${event.sequence}）"
                        )
                    )
                } else {
                    listener.onSendProgress(
                        false,
                        0,
                        msg(
                            "The computer decrypted the text, but another program blocked clipboard access. Retry.",
                            "电脑已解密内容，但剪贴板被其他程序占用，请重试。"
                        )
                    )
                }
            }
            is ClientSessionEvent.SecurityFailure -> abortForSecurity(event.reason)
            ClientSessionEvent.Ignored -> Unit
        }
    }

    internal fun abortForSecurity(warning: String) {
        queuedShareText = null
        closeGattOnly()
        resetTransport()
        session?.reset()
        emitState(
            ConnectionState.SecurityBlocked(warning),
            msg("Suspicious device blocked", "已拦截可疑设备"),
            warning
        )
    }

    private fun enqueueMessage(payload: ByteArray) {
        val msgId = nextMessageId
        nextMessageId = (nextMessageId + 1) and 0xFFFF
        if (nextMessageId == 0) nextMessageId = 1

        val chunks = ChunkCodec.split(msgId, payload, negotiatedChunkBytes)
        if (isSendingPayload) {
            totalChunksForSend = maxOf(1, chunks.size)
        }
        chunks.forEach(writeQueue::addLast)
        if (!writeInFlight) {
            drainNextWrite()
        }
    }

    internal fun drainNextWrite() {
        val activeGatt = gatt ?: return
        val characteristic = writeChar ?: return
        val chunk = writeQueue.pollFirst() ?: run {
            writeInFlight = false
            return
        }
        writeInFlight = true
        val started = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            activeGatt.writeCharacteristic(
                characteristic,
                chunk,
                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
            ) == android.bluetooth.BluetoothStatusCodes.SUCCESS
        } else {
            @Suppress("DEPRECATION")
            characteristic.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
            @Suppress("DEPRECATION")
            characteristic.value = chunk
            @Suppress("DEPRECATION")
            activeGatt.writeCharacteristic(characteristic)
        }
        if (!started) {
            writeInFlight = false
            writeQueue.clear()
            mainHandler.removeCallbacks(ackTimeoutRunnable)
            session?.cancelPendingAck()
            isSendingPayload = false
            listener.onSendProgress(false, 0, msg("Could not start Bluetooth write. Retry.", "无法发起蓝牙写入，请重试。"))
        }
    }

    internal fun enableNotifications(activeGatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
        activeGatt.setCharacteristicNotification(characteristic, true)
        val cccd = characteristic.getDescriptor(CCCD_UUID) ?: run {
            startMutualAuthHandshake()
            return
        }
        val ok = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            activeGatt.writeDescriptor(cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE) ==
                android.bluetooth.BluetoothStatusCodes.SUCCESS
        } else {
            @Suppress("DEPRECATION")
            cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
            @Suppress("DEPRECATION")
            activeGatt.writeDescriptor(cccd)
        }
        if (!ok) {
            emitState(
                ConnectionState.Disconnected,
                msg("Could not enable secure notifications", "无法启用安全通知通道"),
                msg("Reconnect to the computer.", "请重新连接电脑。")
            )
            closeGattOnly()
        }
    }

    internal fun emitState(state: ConnectionState, status: String, detail: String) {
        mainHandler.post { listener.onStateChanged(state, status, detail) }
    }

    private val scanCallback = BleScanCallback(
        mainHandler,
        ::handleScanResult,
        ::handleScanFailure
    )

    private fun handleScanResult(result: ScanResult) {
        val device = result.device ?: return
        val name = result.scanRecord?.deviceName ?: device.name
            ?: msg("Windows computer (${device.address.takeLast(5)})", "Windows 电脑（${device.address.takeLast(5)}）")
        discoveredMap[device.address] = DiscoveredComputer(device.address, name, result.rssi, device)
        listener.onDevicesUpdated(discoveredMap.values.toList())
        if (gatt == null && shouldAutoConnectCurrentScan) {
            if (preferredDeviceAddress != null && device.address.equals(preferredDeviceAddress, ignoreCase = true)) {
                shouldAutoConnectCurrentScan = false
                connect(device, name, isAutoConnect = true)
            } else if (discoveredMap.size == 1) {
                mainHandler.removeCallbacks(autoConnectFallbackRunnable)
                mainHandler.postDelayed(autoConnectFallbackRunnable, RPA_FALLBACK_DELAY_MS)
            } else {
                mainHandler.removeCallbacks(autoConnectFallbackRunnable)
            }
        }
    }

    private fun handleScanFailure(errorCode: Int) {
        isScanning = false
        emitState(
            ConnectionState.Disconnected,
            msg("Bluetooth scan failed (error $errorCode)", "蓝牙扫描失败（错误码 $errorCode）"),
            msg("Enable Bluetooth and retry.", "请确认蓝牙已开启后重试。")
        )
    }

    internal val gattCallback = BleGattCallback(this, mainHandler)

    internal fun onNotifyBytes(activeGatt: BluetoothGatt, data: ByteArray) {
        mainHandler.post {
            if (activeGatt !== gatt) return@post
            val complete = notifyReassembler.append(data)
            if (complete != null) {
                handleServerMessage(complete)
            }
        }
    }

    companion object {
        internal val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
        private const val SCAN_TIMEOUT_MS = 10_000L
        private const val ACK_TIMEOUT_MS = 10_000L
        private const val RPA_FALLBACK_DELAY_MS = 2_000L
        internal const val GATT_ERROR_133 = 133
    }
}
