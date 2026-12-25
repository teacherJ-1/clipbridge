import CoreBluetooth
import CryptoKit
import Foundation
import Security

struct DerivedBleProfile {
    let serviceUUID: CBUUID
    let writeCharacteristicUUID: CBUUID
    let notifyCharacteristicUUID: CBUUID
    let keyFingerprint: String
}

struct SessionKeys {
    let serverAuthKey: SymmetricKey
    let clientAuthKey: SymmetricKey
    let clientToServerKey: SymmetricKey
    let serverToClientKey: SymmetricKey
}

enum CBMessageType: UInt8 {
    case clientHello = 0x01
    case serverHello = 0x02
    case clientFinish = 0x03
    case sessionReady = 0x04
    case clipPayload = 0x10
    case clipAck = 0x11
}

enum CBClipboardPayloadType: UInt8 {
    case utf8Text = 0x01
}

enum ClipBridgeCryptoError: LocalizedError {
    case invalidPairingCode(String)
    case invalidHandshake(String)
    case serverAuthenticationFailed
    case payloadTooLarge

    var errorDescription: String? {
        switch self {
        case .invalidPairingCode(let msg): return msg
        case .invalidHandshake(let msg): return msg
        case .serverAuthenticationFailed:
            return AppStrings.t("The target computer failed authentication. A Bluetooth impersonation or hijacking attempt may be present.", "安全校验失败：目标电脑未通过身份认证，可能存在蓝牙冒充或劫持风险！")
        case .payloadTooLarge:
            return AppStrings.t("Clipboard text exceeds the 64 KiB limit.", "文本超过 64 KiB 限制。")
        }
    }
}

enum ClipBridgeCrypto {
    static let protocolVersion: UInt8 = 0x02
    static let pskLength = 16
    static let nonceLength = 16
    static let uncompressedP256Length = 65
    static let hmacTagLength = 32
    static let maximumClipboardBytes = 64 * 1024

    private static let hkdfSalt = Data("ClipBridge-v2-Salt".utf8)
    private static let handshakeDomain = Data("CB2-HANDSHAKE".utf8)
    private static let base32Alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

    static func parsePairingInput(_ input: String) throws -> Data {
        var cleaned = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = cleaned.lowercased()
        if lower.hasPrefix("cb2://pair/") {
            cleaned = String(cleaned.dropFirst("cb2://pair/".count))
        } else if lower.hasPrefix("cb2://") {
            cleaned = String(cleaned.dropFirst("cb2://".count))
        } else if lower.hasPrefix("cb2:") {
            cleaned = String(cleaned.dropFirst("cb2:".count))
        }

        var output = Data()
        var buffer: UInt32 = 0
        var bitsLeft = 0
        var symbolCount = 0

        for ch in cleaned {
            if ch == "-" || ch == " " || ch == "_" || ch == "\r" || ch == "\n" || ch == "\t" || ch == "=" {
                continue
            }
            guard ch.isASCII else { throw ClipBridgeCryptoError.invalidPairingCode(AppStrings.t("Invalid Base32 character.", "配对码包含无效字符。")) }
            let upper = Character(String(ch).uppercased())
            guard let idx = base32Alphabet.firstIndex(of: upper) else {
                throw ClipBridgeCryptoError.invalidPairingCode(AppStrings.t("Invalid Base32 character.", "配对码包含无效字符。"))
            }
            buffer = ((buffer << 5) | UInt32(idx)) & 0x7FFF
            bitsLeft += 5
            symbolCount += 1
            if bitsLeft >= 8 {
                let byte = UInt8((buffer >> UInt32(bitsLeft - 8)) & 0xFF)
                output.append(byte)
                bitsLeft -= 8
            }
        }

        guard (symbolCount * 5) / 8 == output.count,
              bitsLeft < 5,
              bitsLeft == 0 || (buffer & ((1 << bitsLeft) - 1)) == 0 else {
            throw ClipBridgeCryptoError.invalidPairingCode(AppStrings.t("Invalid Base32 length or non-zero trailing bits.", "Base32 长度无效或末尾存在非零填充位。"))
        }
        guard output.count == pskLength else {
            throw ClipBridgeCryptoError.invalidPairingCode(AppStrings.t("Invalid pairing code length. Scan the computer QR code again or check the input.", "配对码长度不正确，请重新扫描电脑二维码或检查输入。"))
        }
        return output
    }

    static func deriveBleProfile(psk: Data) -> DerivedBleProfile {
        let serviceUUID = deriveRfc4122UUID(psk: psk, info: "cb2-ble-service-uuid")
        let writeUUID = deriveRfc4122UUID(psk: psk, info: "cb2-ble-write-uuid")
        let notifyUUID = deriveRfc4122UUID(psk: psk, info: "cb2-ble-notify-uuid")
        let fpData = hkdf(ikm: psk, salt: hkdfSalt, info: "cb2-key-fingerprint", length: 4)
        let hex = fpData.map { String(format: "%02X", $0) }.joined()
        let fingerprint = "K-\(hex.prefix(4))-\(hex.suffix(4))"
        return DerivedBleProfile(
            serviceUUID: serviceUUID,
            writeCharacteristicUUID: writeUUID,
            notifyCharacteristicUUID: notifyUUID,
            keyFingerprint: fingerprint
        )
    }

    static func deriveRfc4122UUID(psk: Data, info: String) -> CBUUID {
        var bytes = [UInt8](hkdf(ikm: psk, salt: hkdfSalt, info: info, length: 16))
        bytes[6] = (bytes[6] & 0x0F) | 0x40
        bytes[8] = (bytes[8] & 0x3F) | 0x80
        let hex = bytes.map { String(format: "%02X", $0) }.joined()
        let uuidString = "\(hex.prefix(8))-\(hex.dropFirst(8).prefix(4))-\(hex.dropFirst(12).prefix(4))-\(hex.dropFirst(16).prefix(4))-\(hex.dropFirst(20))"
        return CBUUID(string: uuidString)
    }

    static func randomBytes(count: Int) -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed")
        return data
    }

    static func buildHandshakeTranscript(
        clientNonce: Data,
        clientPub: Data,
        serverNonce: Data,
        serverPub: Data
    ) -> Data {
        var transcript = Data()
        transcript.append(handshakeDomain)
        transcript.append(protocolVersion)
        transcript.append(clientNonce)
        transcript.append(clientPub)
        transcript.append(serverNonce)
        transcript.append(serverPub)
        return transcript
    }

    static func deriveSessionKeys(
        sharedSecret: Data,
        psk: Data,
        clientNonce: Data,
        serverNonce: Data
    ) -> SessionKeys {
        var ikm = Data()
        ikm.append(sharedSecret)
        ikm.append(psk)
        defer {
            if !ikm.isEmpty {
                ikm.resetBytes(in: ikm.startIndex..<ikm.endIndex)
            }
        }

        var salt = Data()
        salt.append(clientNonce)
        salt.append(serverNonce)

        return SessionKeys(
            serverAuthKey: hkdfKey(ikm: ikm, salt: salt, info: "cb2-server-auth", length: 32),
            clientAuthKey: hkdfKey(ikm: ikm, salt: salt, info: "cb2-client-auth", length: 32),
            clientToServerKey: hkdfKey(ikm: ikm, salt: salt, info: "cb2-c2s-aes256", length: 32),
            serverToClientKey: hkdfKey(ikm: ikm, salt: salt, info: "cb2-s2c-aes256", length: 32)
        )
    }

    static func verifyServerTag(_ serverTag: Data, transcript: Data, key: SymmetricKey) -> Bool {
        HMAC<SHA256>.isValidAuthenticationCode(serverTag, authenticating: transcript, using: key)
    }

    static func computeClientTag(transcript: Data, serverTag: Data, key: SymmetricKey) -> Data {
        var input = Data()
        input.append(transcript)
        input.append(serverTag)
        let mac = HMAC<SHA256>.authenticationCode(for: input, using: key)
        return Data(mac)
    }

    static func encryptClipPayload(
        key: SymmetricKey,
        sequence: UInt64,
        plaintext: Data
    ) throws -> Data {
        guard plaintext.count <= maximumClipboardBytes else {
            throw ClipBridgeCryptoError.payloadTooLarge
        }

        var nonceData = Data(repeating: 0, count: 4)
        nonceData.appendLE(sequence)
        let nonce = try AES.GCM.Nonce(data: nonceData)

        var aad = Data()
        aad.append(CBMessageType.clipPayload.rawValue)
        aad.appendLE(sequence)
        aad.append(CBClipboardPayloadType.utf8Text.rawValue)

        let sealed = try AES.GCM.seal(plaintext, using: key, nonce: nonce, authenticating: aad)
        var frame = Data()
        frame.append(aad)
        frame.append(sealed.ciphertext)
        frame.append(sealed.tag)
        return frame
    }

    static func buildSessionReady(key: SymmetricKey, status: UInt8 = 0) -> Data {
        var header = Data([CBMessageType.sessionReady.rawValue, status])
        header.append(contentsOf: HMAC<SHA256>.authenticationCode(for: header, using: key))
        return header
    }

    static func verifySessionReady(_ frame: Data, key: SymmetricKey) -> UInt8? {
        guard frame.count == 2 + hmacTagLength, frame[0] == CBMessageType.sessionReady.rawValue else { return nil }
        let header = frame.prefix(2)
        let supplied = frame.suffix(hmacTagLength)
        guard HMAC<SHA256>.isValidAuthenticationCode(Data(supplied), authenticating: Data(header), using: key) else { return nil }
        return frame[1]
    }

    static func buildClipAck(key: SymmetricKey, sequence: UInt64, status: UInt8) -> Data {
        var header = Data([CBMessageType.clipAck.rawValue])
        header.appendLE(sequence)
        header.append(status)
        header.append(contentsOf: HMAC<SHA256>.authenticationCode(for: header, using: key))
        return header
    }

    static func parseClipAck(_ frame: Data, key: SymmetricKey) -> (sequence: UInt64, status: UInt8)? {
        guard frame.count == 10 + hmacTagLength, frame[0] == CBMessageType.clipAck.rawValue,
              frame[9] == 0 || frame[9] == 1 else { return nil }
        let header = frame.prefix(10)
        guard HMAC<SHA256>.isValidAuthenticationCode(Data(frame.suffix(hmacTagLength)), authenticating: Data(header), using: key) else { return nil }
        return (frame.readUInt64LE(at: 1), frame[9])
    }

    private static func hkdf(ikm: Data, salt: Data, info: String, length: Int) -> Data {
        let key = hkdfKey(ikm: ikm, salt: salt, info: info, length: length)
        return key.withUnsafeBytes { Data($0) }
    }

    private static func hkdfKey(ikm: Data, salt: Data, info: String, length: Int) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikm),
            salt: salt,
            info: Data(info.utf8),
            outputByteCount: length
        )
    }
}


