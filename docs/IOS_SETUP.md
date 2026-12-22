# iOS（iPhone）完整安装与配置教程

苹果限制未上架 App Store 的软件必须经过个人签名才能安装。本仓库已通过 GitHub Actions 云端 macOS 自动编好了 **`ClipBridge-ios-unsigned.ipa`**，你**不需要买 Mac，也不需要付费苹果开发者账号**，用普通免费 Apple ID 就能装到 iPhone 上。

---

## 第一步：下载 IPA 与准备 Windows 环境

1. 打开本仓库 [Releases 页面](https://github.com/teacherJ-1/clipbridge/releases/latest)，下载 **`ClipBridge-ios-unsigned.ipa`** 到 Windows 电脑。
2. 如果你平时没用 Windows 连过 iPhone，请先安装 Apple 官方驱动（**务必下官网独立版，不要装微软商店版**）：
   - iTunes Windows 版（Apple 官网）
   - iCloud Windows 版（Apple 官网，Sideloadly 依赖其 Apple 组件）
3. 用原装或支持数据传输的线把 iPhone 连上电脑，手机弹窗点击 **「信任此电脑」** 并输入锁屏密码。

---

## 第二步：选择一种方式安装到 iPhone

### 方式 A：Sideloadly（首次体验最快，约 3 分钟）

1. 下载安装 [Sideloadly](https://sideloadly.io/)（Windows 64-bit）。
2. 启动 Sideloadly，确认顶部 `iDevice` 下拉框已经识别出你的 iPhone。
3. 把下载好的 **`ClipBridge-ios-unsigned.ipa`** 直接拖进左侧的 `IPA` 图标框。
4. 在 `Apple account` 输入你的普通 Apple ID。
5. 点击 **Start**：
   - 首次会要求输入 Apple ID 密码和苹果发到你设备上的 6 位双重验证码（该信息仅发往苹果官方签名服务器申请个人 7 天证书）。
   - 进度条走完显示 **`Done`** 后，iPhone 桌面就会出现 **ClipBridge** 图标。

### 方式 B：SideStore / AltStore（适合长期日常使用）

> 免费 Apple ID 签名的 App **每 7 天会过期一次**，过期前刷新一下即可，不会丢失数据。

- **SideStore**（推荐，续签不用开电脑）：按 [SideStore 官方教程](https://sidestore.io/) 装好 SideStore 后，把 `ClipBridge-ios-unsigned.ipa` 传到 iPhone「文件」里，在 SideStore 点左上角 `+` 导入安装；以后每 7 天在手机上连 Wi-Fi 点一下 Refresh 即可。
- **AltStore**：Windows 上装 AltServer，连同一 Wi-Fi 时可在 iPhone 上直接点击续签。

### 方式 C：如果你有 macOS 电脑（原生 Xcode 编译）

1. 克隆本仓库，用 Xcode 打开 `ios/ClipBridge.xcodeproj`。
2. 选中左侧 `ClipBridge` Target → **Signing & Capabilities** → 勾选 `Automatically manage signing`，在 `Team` 中选择你自己的个人账号。
3. 如提示 Bundle Identifier 冲突，把 `Bundle Identifier` 随便改一个唯一前缀（如 `com.yourname.clipbridge`）。
4. 顶部设备选你的 iPhone，点运行按钮（`Cmd + R`）直接编译装到手机。

---

## 第三步：iPhone 首次打开前的 2 个必做设置（iOS 16+）

如果直接点桌面上的 ClipBridge 提示「未受信任的开发者」或「需要开发者模式」，按下面顺序操作一次即可（以后不用再设）：

1. **信任个人开发者证书**
   - 打开 iPhone **设置 → 通用 → VPN 与设备管理**
   - 在「开发者 App」下找到你的 Apple ID → 点进去 → 点击 **「信任」**。
2. **开启开发者模式**
   - 打开 iPhone **设置 → 隐私与安全性** → 拉到最底部找到 **「开发者模式」** → 打开开关。
   - 按系统提示重启一次 iPhone，重启后解锁点 **「打开」** 确认。

---

## 第四步：离线扫码配对与使用

1. 在 Windows 上运行 `ClipBridge.exe`，确保左上角为绿色 **「广播中」**，右侧显示二维码。
2. 两种扫码方式二选一：
   - **App 内扫码**：打开 iPhone 端 **ClipBridge** → 点 **「扫描电脑二维码」** → 对准电脑二维码扫一下；
   - **系统相机直扫**：直接打开 iPhone 自带相机对准电脑二维码，点击屏幕弹出的黄色条 **「在 ClipBridge 中打开」** 即可自动完成配对！
3. 允许 ClipBridge 使用蓝牙权限。大约 1~2 秒后，界面顶部盾牌变绿显示 **「已通过双向加密认证」**，且安全指纹（`K-XXXX-XXXX`）与 Windows 端完全一致。
4. **日常发送技巧**：
   - 在任意 App 里复制文本；
   - 切回 ClipBridge，直接点主按钮（采用 iOS 16+ 原生 `PasteButton`，**不会每次弹“允许粘贴”系统弹窗**）；
   - 1 秒内文本就会加密写入 Windows 剪贴板，手机端收到 Windows 的 `ClipAck` 确认提示，直接在电脑按 `Ctrl+V` 即可。

---

## 常见问题排查

- **扫码后一直显示「未发现电脑」？**
  1. 确认 Windows 蓝牙开关已打开，且 `ClipBridge.exe` 没有处于「已隐身（未广播）」状态（若开启了隐身按需模式，先点一下「唤醒广播 60 秒」）。
  2. 核对手机和电脑上的 **安全指纹（`K-XXXX-XXXX`）** 是否一致；如果电脑端曾点过「重置密钥」，需要在手机上点「解除配对」再重新扫一次码。
- **提示「安全校验失败：目标电脑未通过身份认证」？**
  - 这是防钓鱼保护生效了（双方配对密钥不一致或附近存在异常蓝牙设备）。解除配对后重新扫电脑屏幕上的当前二维码即可。
- **7 天后点不开 App 闪退了？**
  - 免费个人证书到期了，用 Sideloadly / SideStore 重新签一次（覆盖安装即可，不用卸载，Keychain 里保存的配对密钥不会丢）。
