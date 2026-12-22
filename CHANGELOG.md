# Changelog

All notable changes to **ClipBridge** will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning (`MAJOR.MINOR.PATCH`).

## [1.0.0] - 2026-12-22

### Added
- **Unified Sketchbook Design System** across Windows (custom GDI+ ink-bordered cards and live hand-drawn tray icon), Android (warm paper `#FAF6EE` & ink `#24292F` Material 3 cards), and iOS (SwiftUI warm sketchbook cards & accent palette).
- **English-First Bilingual i18n** on Windows, Android, and iOS: defaults strictly to English (`en`) on first launch with a one-click `EN / 中文` toggle persisted locally.
- **CBv2 Offline Encrypted BLE Protocol**: 128-bit offline PSK QR pairing, HKDF-derived stealth BLE UUIDs, 1-RTT mutual authentication (`P-256 ECDH` + `HMAC-SHA256`), and `AES-256-GCM` chunked transport up to 64 KiB UTF-8.
- **Windows Receiver**: Stealth 60-second on-demand wake mode, privacy preview masking, optional OS-level BLE link encryption, DPAPI key storage, and `--probe` hardware diagnostics.
- **Governance & Dual-Licensing**: Standardized under **GNU AGPL-3.0-only + Commercial Dual-Licensing**, with `ASSETS_LICENSE.md`, `SECURITY.md`, `CONTRIBUTING.md`, and structured GitHub Issue templates.
