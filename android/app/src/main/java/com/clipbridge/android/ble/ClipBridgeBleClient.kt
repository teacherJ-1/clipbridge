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
    internal val mtuTimeoutRunnable = Runnable {
        val activeGatt = gatt ?: return@Runnable
        negotiatedChunkBytes = 20
        if (activeGatt.discoverServices()) return@Runnable
        closeGattOnly()
        emitState(ConnectionState.Disconnected, "Service discovery failed after MTU timeout", "Please reconnect.")
    }
    internal val ackTimeoutRunnable = Runnable {
        if (isSendingPayload) {
            isSendingPayload = false
            listener.onSendProgress(false, 0, "Clipboard acknowledgement timed out. Retry the transfer.")
        }
    }

    val currentFingerprint: String? get() = profile?.keyFingerprint
    val isPaired: Boolean get() = session != null && profile != null
    val isReadyToSend: Boolean
        get() = session?.isAuthenticated == true && gatt != null && writeChar != null && !isSendingPayload

    private val stopScanRunnable = Runnable {
        stopScanInternal()
        if (gatt == null && isPaired) {
            val msg = BleMessages.text(
                isZh,
                if (discoveredMap.isEmpty()) "No paired computer found. Check advertising and pairing codes."
                else "Select a computer below to establish an encrypted connection",
                if (discoveredMap.isEmpty()) "未发现已配对电脑，请确认电脑正在广播且配对码一致。"
                else "请选择下方电脑建立加密连接"
            )
            emitState(ConnectionState.Disconnected, msg, "")
        }
    }

    fun setLanguage(isZh: Boolean) { this.isZh = isZh }

    fun setPsk(newPsk: ByteArray?, lastDeviceAddress: String? = null) {
        disconnect()
        session?.destroy()
        preferredDeviceAddress = lastDeviceAddress
        if (newPsk != null) {
            session = ClientSession(newPsk)
            profile = ClipBridgeCrypto.deriveBleProfile(newPsk)
            emitState(
                ConnectionState.Disconnected,
                "Paired (${profile?.keyFingerprint})",
                "Tap Scan & Connect to find nearby Windows computers."
            )
        } else {
            session = null
            profile = null
            emitState(ConnectionState.Unpaired, "No computer paired", "Scan the Windows QR code or enter the pairing code first.")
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
        shouldAutoConnectCurrentScan = autoConnectLast && !preferredDeviceAddress.isNullOrBlank()
        val currentProfile = profile ?: run {
            emitState(ConnectionState.Unpaired, "No computer paired", "Scan the computer QR code to pair first.")
            return
        }
        val btAdapter = adapter
        if (btAdapter == null || !btAdapter.isEnabled) {
            emitState(ConnectionState.Disconnected, "Turn on Bluetooth first", "Turn on Bluetooth in system settings and retry.")
            return
        }

        stopScanInternal()
        discoveredMap.clear()
        listener.onDevicesUpdated(emptyList())

        val scanner = btAdapter.bluetoothLeScanner ?: run {
            emitState(ConnectionState.Disconnected, "Bluetooth scanner unavailable", "Enable Bluetooth and grant Nearby Devices permission.")
            return
        }

        val filter = ScanFilter.Builder().setServiceUuid(ParcelUuid(currentProfile.serviceUuid)).build()
        val settings = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()

        isScanning = true
        emitState(
            ConnectionState.Scanning,
            "Scanning for paired computers...",
            "Matching only the current private BLE service (${currentProfile.keyFingerprint})"
        )
        scanner.startScan(listOf(filter), settings, scanCallback)
        mainHandler.postDelayed(stopScanRunnable, SCAN_TIMEOUT_MS)
    }

    fun connect(device: BluetoothDevice, displayName: String? = null) {
        stopScanInternal()
        gatt133RetryRunnable?.let(mainHandler::removeCallbacks)
        gatt133RetryRunnable = null
        closeGattOnly()
        resetTransport()
        session?.reset()

        lastConnectDevice = device
        gatt133Retried = false
        shouldAutoConnectCurrentScan = false
        connectedDeviceName = displayName?.takeIf { it.isNotBlank() }
            ?: device.name?.takeIf { it.isNotBlank() }
            ?: "Windows computer (${device.address.takeLast(5)})"

        emitState(ConnectionState.Connecting(connectedDeviceName), "Connecting to $connectedDeviceName...", "")
        gatt = device.connectGatt(context, false, gattCallback, BluetoothDevice.TRANSPORT_LE)
    }

    fun disconnect() {
        gatt133RetryRunnable?.let(mainHandler::removeCallbacks)
        gatt133RetryRunnable = null
        lastConnectDevice = null
        stopScanInternal()
        closeGattOnly()
        resetTransport()
        session?.reset()
        if (isPaired) {
            emitState(ConnectionState.Disconnected, "Bluetooth disconnected", "")
        }
    }

    fun sendText(text: String) {
        val activeSession = session
        if (!isReadyToSend || activeSession == null) {
            listener.onSendProgress(false, 0, "Secure channel is not ready. Connect and authenticate first.")
            return
        }
        try {
            val (_, frame) = activeSession.encryptClipboardText(text)
            mainHandler.removeCallbacks(ackTimeoutRunnable)
            mainHandler.postDelayed(ackTimeoutRunnable, 10_000)
            val byteCount = text.toByteArray(Charsets.UTF_8).size
            isSendingPayload = true
            listener.onSendProgress(true, 5, "Encrypting and sending $byteCount bytes (AES-256-GCM)...")
            enqueueMessage(frame)
        } catch (e: Exception) {
            isSendingPayload = false
            listener.onSendProgress(false, 0, e.message ?: "Encrypted send failed")
        }
    }

    private fun stopScanInternal() {
        mainHandler.removeCallbacks(stopScanRunnable)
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
        gatt133RetryRunnable?.let(mainHandler::removeCallbacks)
        gatt133RetryRunnable = null
        lastConnectDevice = null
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
        emitState(ConnectionState.Authenticating, "Performing P-256 mutual authentication...", "")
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
                emitState(
                    ConnectionState.Authenticated(connectedDeviceName, negotiatedChunkBytes),
                    "Mutual authentication succeeded",
                    "Forward-secret session established (MTU chunks $negotiatedChunkBytes B). Clipboard is ready to send."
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
                    listener.onSendProgress(false, 100, "Encrypted and written to the Windows clipboard (#${event.sequence})")
                } else {
                    listener.onSendProgress(false, 0, "The computer decrypted the text, but another program blocked clipboard access. Retry.")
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
        emitState(ConnectionState.SecurityBlocked(warning), "Suspicious device blocked", warning)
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
            isSendingPayload = false
            listener.onSendProgress(false, 0, "Could not start Bluetooth write. Retry.")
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
            emitState(ConnectionState.Disconnected, "Could not enable secure notifications", "Reconnect to the computer.")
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
        val name = result.scanRecord?.deviceName ?: device.name ?: "Windows computer (${device.address.takeLast(5)})"
        discoveredMap[device.address] = DiscoveredComputer(device.address, name, result.rssi, device)
        listener.onDevicesUpdated(discoveredMap.values.toList())
        if (gatt == null && shouldAutoConnectCurrentScan && preferredDeviceAddress != null &&
            device.address.equals(preferredDeviceAddress, ignoreCase = true)) {
            shouldAutoConnectCurrentScan = false
            connect(device, name)
        }
    }

    private fun handleScanFailure(errorCode: Int) {
        isScanning = false
        emitState(ConnectionState.Disconnected, "Bluetooth scan failed (error $errorCode)", "Enable Bluetooth and retry.")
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
        internal const val GATT_ERROR_133 = 133
    }
}
