package com.clipbridge.android.ble

object BleMessages {
    fun text(isZh: Boolean, en: String, zh: String): String = if (isZh) zh else en
}
