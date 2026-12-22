# Contributing to ClipBridge

Thank you for your interest in improving **ClipBridge**!

## Development Standards

1. **Cross-Platform Protocol Parity**: Any change to the CBv2 framing, HKDF derivation, ECDH handshake, or AES-256-GCM payload layout must be mirrored and unit-tested across Windows (`windows/ClipBridge.Tests`), Android, and iOS.
2. **English-First Bilingual UI**: Default UI language on first launch must remain English (`en`), with full Simplified Chinese (`zh`) parity and local persistence.
3. **Sketchbook Aesthetic**: Keep the native, lightweight hand-drawn paper-and-ink design (`#FAF6EE` / `#FFFDF8` / `#24292F` / `#E66424`) without adding heavy UI frameworks or third-party cloud dependencies.
4. **Zero Telemetry**: Never introduce analytics, crash uploaders, or internet-dependent services.

## Local Verification

```powershell
# Windows unit tests
dotnet test windows/ClipBridge.Tests/ClipBridge.Tests.csproj -v minimal
```

## Dual-Licensing Contributor Grant

ClipBridge is dual-licensed under **GNU AGPL-3.0-only** and a **Commercial License** offered by the original author (`teacherJ-1`).

By submitting a Pull Request or patch to this repository, you agree that:

1. Your contribution is your original work and you have the right to submit it.
2. You grant the project maintainer (`teacherJ-1`) a perpetual, worldwide, non-exclusive, royalty-free, irrevocable license to distribute your contribution under both **GNU AGPL-3.0-only** and any **Commercial License** offered for ClipBridge (including educational institution deployment, closed-source commercial licensing, and custom scenario development).

If you prefer not to grant this dual-licensing right, please open an issue to discuss before submitting code.
