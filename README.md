<div align="center">

![ClipBridge Hand-Drawn Banner](assets/banner-sketch.jpg)

# ClipBridge

**No Wi-Fi, no cloud: encrypt and send your iPhone / Android clipboard to Windows over Bluetooth Low Energy (BLE).**

[![CI (Win / Android / iOS)](https://github.com/teacherJ-1/clipbridge/actions/workflows/ci.yml/badge.svg)](https://github.com/teacherJ-1/clipbridge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/teacherJ-1/clipbridge?color=2563eb)](https://github.com/teacherJ-1/clipbridge/releases/latest)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Android%20(Beta)%20%7C%20iOS-0f766e)]()
[![Protocol](https://img.shields.io/badge/crypto-P--256%20ECDH%20%2B%20AES--256--GCM-1e293b)]()
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-orange)](LICENSE)

**English** | [简体中文](README_zh.md)

</div>

When you need to copy an OTP code, link, or private note from your phone to a Windows PC under **corporate intranet isolation, campus Wi-Fi AP isolation, travel/train offline environments, or strict privacy requirements**, cloud messengers and LAN transfer tools stop working.

**ClipBridge** takes a different path: **peer-to-peer Bluetooth Low Energy (BLE), 100% offline, zero certificate setup on Windows, and a custom end-to-end encrypted protocol (CBv2)**. One Windows receiver works seamlessly with both **Android** and **iPhone**.

## How CBv2 Works

![How ClipBridge v2 Works](assets/protocol-sketch.jpg)

1. **Offline QR Pairing**: On first launch, Windows generates a 128-bit Pre-Shared Key (PSK) protected via Windows DPAPI and renders a QR code. Scanning it syncs the key offline—**both the BLE Service UUID and Characteristic UUIDs are derived via HKDF from this key**, making your receiver invisible to generic BLE scanners.
2. **1-RTT Mutual Auth + Encrypted Transfer**: Every BLE connection negotiates an ephemeral `P-256 ECDH` session key. The phone verifies Windows first (anti-spoofing), then Windows verifies the phone (anti-clipboard poisoning), followed by `AES-256-GCM` chunked encryption up to 64 KiB UTF-8 with delivery confirmation.

## Sketchbook UI & Bilingual Experience

<div align="center">
  <img src="assets/screenshot-windows.png" alt="ClipBridge Windows Receiver Screenshot" width="680" />
</div>

- **Unified Sketchbook Design**: Warm paper (`#FAF6EE`), ink-bordered cards (`#FFFDF8` / `#24292F`), and hand-drawn status badges across Windows, Android, and iOS—built natively with zero heavy UI frameworks.
- **English-First with Live Chinese Toggle**: All three clients default to English (`en`) on first launch and include a one-click `EN / 中文` switcher persisted locally.
- **Stealth On-Demand Advertising**: Enable Stealth Mode to auto-stop BLE advertising after 60 seconds of inactivity; wake it for 60 seconds anytime from the system tray.
- **Privacy Masking**: Hide clipboard text from activity logs and tray notifications (showing byte count only).

## Downloads & Quick Start

All release binaries are built directly from source by GitHub Actions with `SHA256SUMS.txt` on the **[Releases page](https://github.com/teacherJ-1/clipbridge/releases/latest)**:

| Platform | Package | Status | Notes |
| --- | --- | --- | --- |
| **Windows 10 / 11 (x64)** | `ClipBridge-win-x64.zip` | Stable | Unzip and run `ClipBridge.exe` (self-contained, no extra .NET install; supports `--probe`) |
| **Android 8.0+** | `ClipBridge-android-beta.apk` | Beta | Direct APK install → scan QR code (zero Google Play Services required) |
| **iOS 16.0+** | `ClipBridge-ios-unsigned.ipa` | Stable | Sideload via Sideloadly / SideStore / AltStore or sign with Xcode |

### Build & Test from Source

```powershell
# Windows (.NET 10 SDK)
dotnet test windows/ClipBridge.Tests/ClipBridge.Tests.csproj -v minimal
dotnet build windows/ClipBridge/ClipBridge.csproj -c Release
```

## Security & Governance

- Security architecture & responsible disclosure: [SECURITY.md](SECURITY.md)
- Contributing & dual-licensing grant: [CONTRIBUTING.md](CONTRIBUTING.md)
- Version history: [CHANGELOG.md](CHANGELOG.md)

## License & Commercial Use

- **Source Code**: Licensed under the **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)** — see [LICENSE](LICENSE).
- **Visual Assets & Branding**: All original hand-drawn artwork and diagrams in `assets/` are **All Rights Reserved** — see [ASSETS_LICENSE.md](ASSETS_LICENSE.md).
- **Commercial Dual-Licensing**: For **Educational Institution Deployment**, **Closed-Source Commercial Licensing**, or **Custom Scenario Development**, please contact **`cj698221@gmail.com`**.
