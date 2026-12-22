# iPhone 客户端（ClipBridge v2）

使用 macOS 上的 Xcode 打开 `ios/ClipBridge.xcodeproj`，在 Signing & Capabilities 中选择你的 Apple ID Team，然后部署到 iPhone 真机（最低 iOS 16.0）。

## 权限与工程配置

工程已自动配置以下 Info.plist 项与全屏启动配置：
- `NSBluetoothAlwaysUsageDescription`：离线蓝牙连接与加密发送
- `NSCameraUsageDescription`：扫描 Windows 端离线配对二维码
- `UILaunchScreen`：真机全屏显示（无上下黑边）

## 使用流程

1. 首次打开点“扫描电脑二维码”（或点“手动输入配对码”），将配对密钥安全存入 iPhone 钥匙串（Keychain）。
2. App 会使用密钥派生出的专属 BLE UUID 自动扫描并重连电脑，建立连接后自动执行 `P-256 ECDH + HMAC-SHA256` 双向身份认证。
   - 若遇到冒充电脑，认证会直接失败并弹出红色安全拦截提示，绝不发送剪贴板内容。
3. 顶部盾牌变绿显示“已通过双向加密认证”后：
   - 点击原生粘贴按钮（`PasteButton`）即可**免系统弹窗**一键加密发送当前剪贴板文本（最大 64 KiB）。
   - 也可在下方输入框直接输入文本发送。
4. 右上角钥匙菜单支持随时重新扫码配对或解除配对。
