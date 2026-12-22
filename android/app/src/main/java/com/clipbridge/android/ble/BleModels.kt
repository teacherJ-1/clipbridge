package com.clipbridge.android.ble

import android.bluetooth.BluetoothDevice

data class DiscoveredComputer(
    val address: String,
    val name: String,
    val rssi: Int,
    val device: BluetoothDevice
)

sealed class ConnectionState {
    object Unpaired : ConnectionState()
    object Disconnected : ConnectionState()
    object Scanning : ConnectionState()
    data class Connecting(val deviceName: String) : ConnectionState()
    object Authenticating : ConnectionState()
    data class Authenticated(val deviceName: String, val chunkBytes: Int) : ConnectionState()
    data class SecurityBlocked(val reason: String) : ConnectionState()
}

interface ClipBridgeBleListener {
    fun onStateChanged(state: ConnectionState, statusText: String, detailText: String)
    fun onDevicesUpdated(devices: List<DiscoveredComputer>)
    fun onSendProgress(isSending: Boolean, progressPercent: Int, message: String)
}

