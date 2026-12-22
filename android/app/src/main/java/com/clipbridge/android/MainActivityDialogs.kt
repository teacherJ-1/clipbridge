package com.clipbridge.android

import android.widget.TextView
import androidx.core.content.ContextCompat
import com.clipbridge.android.ble.ClipBridgeBleClient
import com.clipbridge.android.ble.DiscoveredComputer
import com.clipbridge.android.databinding.ActivityMainBinding
import com.clipbridge.android.storage.PskStore
import com.google.android.material.button.MaterialButton

internal class MainActivityDialogs(
    private val activity: MainActivity,
    private val binding: ActivityMainBinding,
    private val bleClient: ClipBridgeBleClient,
    private val pskStore: PskStore,
    private val isZh: () -> Boolean,
    private val tr: (String, String) -> String
) {
    fun render(devices: List<DiscoveredComputer>) {
        binding.deviceListContainer.removeAllViews()
        if (devices.isEmpty()) {
            val empty = TextView(activity).apply {
                text = if (bleClient.isPaired) {
                    tr(
                        "No computers found yet. Tap Scan & Connect to search nearby.",
                        "暂无发现的电脑。点“扫描并连接”寻找附近已开启接收的 Windows。"
                    )
                } else {
                    tr(
                        "Paired Windows computers nearby will appear here.",
                        "完成离线配对后，附近匹配的 Windows 电脑会显示在这里。"
                    )
                }
                setTextColor(ContextCompat.getColor(activity, R.color.cb_muted))
                textSize = 13f
            }
            binding.deviceListContainer.addView(empty)
            return
        }

        for (item in devices) {
            val btn = MaterialButton(activity, null, com.google.android.material.R.attr.materialButtonOutlinedStyle).apply {
                text = tr(
                    "${item.name}  (RSSI ${item.rssi} dBm) · Tap to connect",
                    "${item.name}  (RSSI ${item.rssi} dBm) · 点击连接"
                )
                isAllCaps = false
                setOnClickListener {
                    pskStore.saveLastDevice(item.address, item.name)
                    bleClient.connect(item.device, item.name)
                }
            }
            binding.deviceListContainer.addView(btn)
        }
    }
}
