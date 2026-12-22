package com.clipbridge.android.ble

import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothProfile
import android.os.Build
import android.os.Handler

    internal class BleGattCallback(private val owner: ClipBridgeBleClient, private val mainHandler: Handler) : BluetoothGattCallback() {
        override fun onConnectionStateChange(activeGatt: BluetoothGatt, status: Int, newState: Int) {
            mainHandler.post {
                if (activeGatt !== owner.gatt) return@post

                // Android vendor stacks occasionally return transient GATT 133 on first connect: auto-retry once
                if (status == ClipBridgeBleClient.GATT_ERROR_133 && !owner.gatt133Retried && owner.lastConnectDevice != null) {
                    owner.gatt133Retried = true
                    owner.closeGattOnly()
                    owner.emitState(ConnectionState.Connecting(owner.connectedDeviceName), "Connection issue (GATT 133). Retrying automatically...", "")
                    owner.gatt133RetryRunnable = Runnable {
                        val retryDev = owner.lastConnectDevice ?: return@Runnable
                        owner.openGatt(retryDev)
                    }.also { mainHandler.postDelayed(it, 350L) }
                    return@post
                }

                if (status != BluetoothGatt.GATT_SUCCESS && newState != BluetoothProfile.STATE_CONNECTED) {
                    owner.closeGattOnly()
                    owner.resetTransport()
                    owner.session?.reset()
                    owner.emitState(ConnectionState.Disconnected, "Bluetooth connection lost (status $status)", "Check that the computer is advertising and retry.")
                    return@post
                }

                when (newState) {
                    BluetoothProfile.STATE_CONNECTED -> {
                        owner.emitState(ConnectionState.Authenticating, "Connected. Negotiating high-throughput MTU...", "")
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
                            owner.emitState(ConnectionState.Disconnected, "Bluetooth disconnected", "")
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
                owner.emitState(ConnectionState.Authenticating, "Discovering private secure service...", "")
                activeGatt.discoverServices()
            }
        }

        override fun onServicesDiscovered(activeGatt: BluetoothGatt, status: Int) {
            mainHandler.post {
                if (activeGatt !== owner.gatt) return@post
                val currentProfile = owner.profile
                if (status != BluetoothGatt.GATT_SUCCESS || currentProfile == null) {
                    owner.emitState(ConnectionState.Disconnected, "Service discovery failed", "")
                    owner.closeGattOnly()
                    return@post
                }
                val service = activeGatt.getService(currentProfile.serviceUuid)
                val wChar = service?.getCharacteristic(currentProfile.writeCharacteristicUuid)
                val nChar = service?.getCharacteristic(currentProfile.notifyCharacteristicUuid)
                if (service == null || wChar == null || nChar == null) {
                    owner.emitState(ConnectionState.Disconnected, "Matching private BLE service not found", "Check that both pairing codes match.")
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
                    owner.emitState(ConnectionState.Disconnected, "Could not subscribe to secure channel (status $status)", "")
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
                    owner.isSendingPayload = false
                    if (owner.session?.isAwaitingHandshake == true) {
                        owner.abortForSecurity("Computer rejected the secure handshake (status $status). Pairing keys may differ or anti-probing cooldown may be active.")
                    } else {
                        owner.listener.onSendProgress(false, 0, "Chunk send failed (status $status). Retry.")
                    }
                    return@post
                }
                if (owner.isSendingPayload && owner.totalChunksForSend > 0) {
                    val sent = owner.totalChunksForSend - owner.writeQueue.size
                    val pct = ((sent * 95) / owner.totalChunksForSend).coerceIn(5, 95)
                    owner.listener.onSendProgress(true, pct, "Encrypting and transferring ($sent/$owner.totalChunksForSend chunks)...")
                }
                if (owner.writeQueue.isNotEmpty()) {
                    owner.drainNextWrite()
                }
            }
        }
    }


