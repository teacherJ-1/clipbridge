# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes |

## Cryptographic & Protocol Scope

ClipBridge implements the **CBv2** offline BLE security protocol:

- **Offline Pairing**: 128-bit Pre-Shared Key (PSK) stored with Windows DPAPI, Android Keystore (AES-256-GCM wrapping in app SharedPreferences), and iOS Keychain; private BLE Service & Characteristic UUIDs derived offline via HKDF.
- **Session Handshake**: 1-RTT mutual authentication using ephemeral `P-256 ECDH` + `HMAC-SHA256` before any clipboard payload is transmitted.
- **Transport Encryption**: `AES-256-GCM` with per-message monotonic sequence nonces, authenticated SessionReady/ClipAck MACs, anti-replay counters, and automatic 60-second lockout on probing attempts.

## Reporting a Vulnerability

Please **do not** disclose cryptographic, BLE pairing, or clipboard injection vulnerabilities in public GitHub issues.

Email **`cj698221@gmail.com`** with:

1. Affected platform(s) (`Windows`, `Android`, `iOS`) and version.
2. Reproduction steps, packet/protocol trace, or proof-of-concept.
3. Potential impact and suggested mitigation (if known).

You will receive an acknowledgment within **72 hours**, and we will coordinate a fix and disclosure timeline together.
