<div align="center">

![ClipBridge 手绘风格横幅](assets/banner-sketch.jpg)

# ClipBridge

**不连 Wi-Fi、不走云端：用低功耗蓝牙（BLE）把 iPhone / Android 剪贴板加密传到 Windows。**

[![CI (Win / Android / iOS)](https://github.com/teacherJ-1/clipbridge/actions/workflows/ci.yml/badge.svg)](https://github.com/teacherJ-1/clipbridge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/teacherJ-1/clipbridge?color=2563eb)](https://github.com/teacherJ-1/clipbridge/releases/latest)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Android%20(Beta)%20%7C%20iOS-0f766e)]()
[![Protocol](https://img.shields.io/badge/crypto-P--256%20ECDH%20%2B%20AES--256--GCM-1e293b)]()
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-orange)](LICENSE)

[English](README.md) | **简体中文**

</div>

在手机上复制了一段验证码、链接或者笔记想发到 Windows 电脑，一旦遇到**公司内网隔离、校园网 AP 隔离、高铁/外出没连同一个 Wi-Fi，或者不想把敏感文本经过任何第三方服务器**时，微信文件传输助手和局域网工具都会失效。

**ClipBridge** 走的是另一条路：**直接用低功耗蓝牙（BLE）点对点传输，100% 离线，Windows 端免证书运行，内置端到端加密协议（CBv2）**。同一台 Windows 接收端同时支持 **Android** 和 **iPhone**。

## 原理一眼看懂

![How ClipBridge v2 Works](assets/protocol-sketch.jpg)

1. **离线扫码配对**：Windows 端首次启动生成 128-bit 离线配对密钥（PSK，Windows DPAPI 加密保存）并渲染二维码。手机扫码同步后，**BLE 服务 UUID 与特征值 UUID 均由该密钥离线派生**，通用蓝牙扫描器无法探测你在运行 ClipBridge。
2. **1-RTT 双向认证 + 加密传输**：每次连接临时协商 `P-256 ECDH` 会话密钥，先由手机验明 Windows 身份（防假电脑钓鱼劫持），再由 Windows 验明手机身份（防恶意设备投毒），通过后使用 `AES-256-GCM` 逐片加密发送（单次最大 64 KiB UTF-8）并返回送达确认。

## 手绘本视觉风格与中英双语

<div align="center">
  <img src="assets/screenshot-windows.png" alt="ClipBridge Windows 接收端截图" width="680" />
</div>

- **三端统一手绘本 UI**：Windows（原生 GDI+ 手绘墨线卡片与手绘托盘图标）、Android（暖纸 `#FAF6EE` + 墨线 `#24292F` Material 3 卡片）、iOS（SwiftUI 手绘本卡片）统一视觉语言，零重型框架依赖。
- **默认英文 + 一键切换中文**：首次启动默认英文（`en`），三端顶部均提供 `EN / 中文` 按钮并持久化保存。
- **隐身按需广播**：开启后无操作 60 秒自动停止 BLE 广播，需要接收时右键托盘点「唤醒广播 60 秒」即可。
- **防窥模式**：日志与托盘气泡仅显示字节数，不暴露剪贴板正文。

## 下载与快速上手

所有平台产物均由 GitHub Actions 从源码自动编译，附带 `SHA256SUMS.txt`，前往 **[Releases 页面](https://github.com/teacherJ-1/clipbridge/releases/latest)** 下载：

| 平台 | 下载文件 | 当前状态 | 说明 |
| --- | --- | --- | --- |
| **Windows 10 / 11 (x64)** | `ClipBridge-win-x64.zip` | 正式版 | 解压双击 `ClipBridge.exe` 即用（内置运行时，支持 `--probe` 硬件自检） |
| **Android 8.0+** | `ClipBridge-android-beta.apk` | Beta | 直接安装 APK → 扫码即用（不依赖谷歌服务） |
| **iOS 16.0+** | `ClipBridge-ios-unsigned.ipa` | 正式版 | 通过 Sideloadly / SideStore / AltStore 或 Xcode 签名安装 |

### 源码构建与测试

```powershell
# Windows (.NET 10 SDK)
dotnet test windows/ClipBridge.Tests/ClipBridge.Tests.csproj -v minimal
dotnet build windows/ClipBridge/ClipBridge.csproj -c Release
```

## 安全与社区规范

- 安全协议与漏洞披露：[SECURITY.md](SECURITY.md)
- 贡献指南与双许可授权：[CONTRIBUTING.md](CONTRIBUTING.md)
- 版本变更记录：[CHANGELOG.md](CHANGELOG.md)

## 开源协议与商业授权

- **源代码协议**：本项目源代码采用 **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)** 开源，详见 [LICENSE](LICENSE)。
- **视觉资产版权**：`assets/` 目录下的原创手绘横幅、协议示意图与品牌素材保留所有权利（All Rights Reserved），详见 [ASSETS_LICENSE.md](ASSETS_LICENSE.md)。
- **商业双授权**：如需 **教育机构部署 / 闭源商业授权 / 定制场景开发**，请联系 **`cj698221@gmail.com`**。
