package com.clipbridge.android.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothProfile
import android.os.Build
import android.os.Handler

@SuppressLint("MissingPermission")
internal class BleGattCallback(private val owner: ClipBridgeBleClient, private val mainHandler: Handler) : BluetoothGattCallback() {
    override fun onConnectionStateChange(activeGatt: BluetoothGatt, status: Int, newState: Int) {
        mainHandler.post {
            if (activeGatt !== owner.gatt) return@post

            // Android vendor stacks occasionally return transient GATT 133 on first connect: auto-retry once
            if (status == ClipBridgeBleClient.GATT_ERROR_133 && !owner.gatt133Retried && owner.lastConnectDevice != null) {
                owner.gatt133Retried = true
                owner.closeGattOnly()
                owner.emitState(
                    ConnectionState.Connecting(owner.connectedDeviceName),
                    owner.msg("Connection issue (GATT 133). Retrying automatically...", "连接异常（GATT 133），正在自动重试..."),
                    ""
                )
                owner.gatt133RetryRunnable = Runnable {
                    val retryDev = owner.lastConnectDevice ?: return@Runnable
                    owner.openGatt(retryDev)
                }.also { mainHandler.postDelayed(it, 350L) }
                return@post
            }

            if (status != BluetoothGatt.GATT_SUCCESS && newState != BluetoothProfile.STATE_CONNECTED) {
                val shouldFallbackScan = owner.isAutoConnectingCached
                owner.closeGattOnly()
                owner.resetTransport()
                owner.session?.reset()
                if (shouldFallbackScan) {
                    // Cached MAC may be stale after Windows rotates its BLE RPA; fall back to UUID scan.
                    owner.clearPreferredDeviceAddress()
                    owner.startScan(autoConnectLast = false)
                    return@post
                }
                owner.emitState(
                    ConnectionState.Disconnected,
                    owner.msg("Bluetooth connection lost (status $status)", "蓝牙连接失败（状态码 $status）"),
                    owner.msg("Check that the computer is advertising and retry.", "请确认电脑正在广播后重试。")
                )
                return@post
            }

            when (newState) {
                BluetoothProfile.STATE_CONNECTED -> {
                    // Shorten BLE connection interval (11.25-15ms) so large clipboard payloads transfer 3-4x faster.
                    activeGatt.requestConnectionPriority(BluetoothGatt.CONNECTION_PRIORITY_HIGH)
                    owner.emitState(
                        ConnectionState.Authenticating,
                        owner.msg("Connected. Negotiating high-throughput MTU...", "已连接，正在协商高速 MTU..."),
                        ""
                    )
                    if (!activeGatt.requestMtu(517)) {
                        owner.negotiatedChunkBytes = 20
                        activeGatt.discoverServices()
                    } else {
                        mainHandler.postDelayed(owner.mtuTimeoutRunnable, 3_000)
                    }
                }
                BluetoothProfile.STATE_DISCONNECTED -> {
                    owner.closeGattOnly()
                    owner.resetTransport()
                    owner.session?.reset()
                    if (owner.isPaired) {
                        owner.emitState(
                            ConnectionState.Disconnected,
                            owner.msg("Bluetooth disconnected", "蓝牙连接已断开"),
                            ""
                        )
                    }
                }
            }
        }
    }

    override fun onMtuChanged(activeGatt: BluetoothGatt, mtu: Int, status: Int) {
        mainHandler.post {
            if (activeGatt !== owner.gatt) return@post
            mainHandler.removeCallbacks(owner.mtuTimeoutRunnable)
            owner.negotiatedChunkBytes = if (status == BluetoothGatt.GATT_SUCCESS && mtu > 23) {
                (mtu - 3).coerceIn(20, 512)
            } else {
                20
            }
            owner.emitState(
                ConnectionState.Authenticating,
                owner.msg("Discovering private secure service...", "正在发现私密安全服务..."),
                ""
            )
            activeGatt.discoverServices()
        }
    }

    override fun onServicesDiscovered(activeGatt: BluetoothGatt, status: Int) {
        mainHandler.post {
            if (activeGatt !== owner.gatt) return@post
            val currentProfile = owner.profile
            if (status != BluetoothGatt.GATT_SUCCESS || currentProfile == null) {
                owner.emitState(
                    ConnectionState.Disconnected,
                    owner.msg("Service discovery failed", "蓝牙服务发现失败"),
                    ""
                )
                owner.closeGattOnly()
                return@post
            }
            val service = activeGatt.getService(currentProfile.serviceUuid)
            val wChar = service?.getCharacteristic(currentProfile.writeCharacteristicUuid)
            val nChar = service?.getCharacteristic(currentProfile.notifyCharacteristicUuid)
            if (service == null || wChar == null || nChar == null) {
                owner.emitState(
                    ConnectionState.Disconnected,
                    owner.msg("Matching private BLE service not found", "未找到匹配的私密蓝牙服务"),
                    owner.msg("Check that both pairing codes match.", "请确认两端配对码一致。")
                )
                owner.closeGattOnly()
                return@post
            }
            owner.writeChar = wChar
            owner.notifyChar = nChar
            owner.enableNotifications(activeGatt, nChar)
        }
    }

    override fun onDescriptorWrite(activeGatt: BluetoothGatt, descriptor: BluetoothGattDescriptor, status: Int) {
        mainHandler.post {
            if (activeGatt !== owner.gatt) return@post
            if (status == BluetoothGatt.GATT_SUCCESS && descriptor.uuid == ClipBridgeBleClient.CCCD_UUID) {
                owner.startMutualAuthHandshake()
            } else {
                owner.emitState(
                    ConnectionState.Disconnected,
                    owner.msg("Could not subscribe to secure channel (status $status)", "无法订阅安全通知通道（状态码 $status）"),
                    ""
                )
                owner.closeGattOnly()
            }
        }
    }

    @Deprecated("Deprecated in API 33")
    override fun onCharacteristicChanged(activeGatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            @Suppress("DEPRECATION")
            val data = characteristic.value?.clone() ?: return
            owner.onNotifyBytes(activeGatt, data)
        }
    }

    override fun onCharacteristicChanged(
        activeGatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        value: ByteArray
    ) {
        owner.onNotifyBytes(activeGatt, value.clone())
    }

    override fun onCharacteristicWrite(
        activeGatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        status: Int
    ) {
        mainHandler.post {
            if (activeGatt !== owner.gatt) return@post
            owner.writeInFlight = false
            if (status != BluetoothGatt.GATT_SUCCESS) {
                owner.writeQueue.clear()
                mainHandler.removeCallbacks(owner.ackTimeoutRunnable)
                owner.session?.cancelPendingAck()
                owner.isSendingPayload = false
                if (owner.session?.isAwaitingHandshake == true) {
                    owner.abortForSecurity(
                        owner.msg(
                            "Computer rejected the secure handshake (status $status). Pairing keys may differ or anti-probing cooldown may be active.",
                            "电脑拒绝了安全握手（状态码 $status），可能配对密钥不一致或触发了防探测冷却。"
                        )
                    )
                } else {
                    owner.listener.onSendProgress(
                        false,
                        0,
                        owner.msg("Chunk send failed (status $status). Retry.", "分片发送失败（状态码 $status），请重试。")
                    )
                }
                return@post
            }
            if (owner.isSendingPayload && owner.totalChunksForSend > 0) {
                val sent = owner.totalChunksForSend - owner.writeQueue.size
                val pct = ((sent * 95) / owner.totalChunksForSend).coerceIn(5, 95)
                owner.listener.onSendProgress(
                    true,
                    pct,
                    owner.msg(
                        "Encrypting and transferring ($sent/${owner.totalChunksForSend} chunks)...",
                        "正在加密传输（$sent/${owner.totalChunksForSend} 分片）..."
                    )
                )
            }
            if (owner.writeQueue.isNotEmpty()) {
                owner.drainNextWrite()
            } else if (owner.isSendingPayload) {
                owner.armAckTimeout()
            }
        }
    }
}


