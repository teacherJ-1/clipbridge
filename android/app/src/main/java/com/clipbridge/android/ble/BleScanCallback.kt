package com.clipbridge.android.ble

import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.os.Handler

internal class BleScanCallback(
    private val mainHandler: Handler,
    private val onResult: (ScanResult) -> Unit,
    private val onFailure: (Int) -> Unit
) : ScanCallback() {
    override fun onScanResult(callbackType: Int, result: ScanResult) {
        mainHandler.post { onResult(result) }
    }

    override fun onScanFailed(errorCode: Int) {
        mainHandler.post { onFailure(errorCode) }
    }
}
