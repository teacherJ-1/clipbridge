import CryptoKit
import XCTest
@testable import ClipBridgeProtocol

final class ClipBridgeProtocolTests: XCTestCase {
    private let psk = Data((1...16).map(UInt8.init))
    private let cNonce = Data(repeating: 0x11, count: 16)
    private let sNonce = Data(repeating: 0x22, count: 16)

    private var vectorKeys: SessionKeys {
        ClipBridgeCrypto.deriveSessionKeys(
            sharedSecret: Data(repeating: 0xAA, count: 32), psk: psk,
            clientNonce: cNonce, serverNonce: sNonce)
    }

    private func hex(_ data: Data) -> String {
        data.map { String(format: "%02X", $0) }.joined()
    }

    func testGoldenVectors() {
        let profile = ClipBridgeCrypto.deriveBleProfile(psk: psk)
        XCTAssertEqual(profile.serviceUUID.uuidString.lowercased(), "ffaeb43f-eb6d-448d-b51f-e25af095e9b4")
        XCTAssertEqual(profile.writeCharacteristicUUID.uuidString.lowercased(), "7f9f7b99-da7d-45b7-823f-b2de21652499")
        XCTAssertEqual(profile.notifyCharacteristicUUID.uuidString.lowercased(), "2d492a76-7cec-4e64-a573-aa86b69ac938")
        XCTAssertEqual(profile.keyFingerprint, "K-F762-E2F1")

        let keys = vectorKeys
        let key = keys.clientToServerKey.withUnsafeBytes { Data($0) }
        XCTAssertEqual(hex(key), "4556DA6A27EB3E85C44D3DFBE413D1CD4B15CCE3AE44637BC40FB34D22EB7BA3")
        let transcript = ClipBridgeCrypto.buildHandshakeTranscript(
            clientNonce: cNonce, clientPub: Data([4]) + Data(repeating: 0x33, count: 64),
            serverNonce: sNonce, serverPub: Data([4]) + Data(repeating: 0x44, count: 64))
        let serverTag = Data(HMAC<SHA256>.authenticationCode(for: transcript, using: keys.serverAuthKey))
        XCTAssertEqual(hex(serverTag), "3340ECA86E0B86A4DCDC7872A8EAC26E09BCE15A147D0D409EE7E357D8171841")
        XCTAssertTrue(ClipBridgeCrypto.verifyServerTag(serverTag, transcript: transcript, key: keys.serverAuthKey))
        let clientTag = ClipBridgeCrypto.computeClientTag(
            transcript: transcript, serverTag: serverTag, key: keys.clientAuthKey)
        XCTAssertEqual(hex(clientTag), "1E6E9A721A331EA38C7C1BDA3857DACFA95B231DA9A12ABDF1245422739B4DE2")
    }

    func testSessionReadyAndClipAckVectorsAndTamperRejection() {
        let keys = vectorKeys
        let ready = ClipBridgeCrypto.buildSessionReady(key: keys.serverToClientKey)
        XCTAssertEqual(ready.count, 34)
        XCTAssertEqual(hex(ready), "040010DA0ADFBD19C1518B2D6B86CD8DA39A1367931624812E516EDC7DB1C0C8A3A6")
        XCTAssertEqual(ClipBridgeCrypto.verifySessionReady(ready, key: keys.serverToClientKey), 0)
        var forged = ready
        forged[2] ^= 1
        XCTAssertNil(ClipBridgeCrypto.verifySessionReady(forged, key: keys.serverToClientKey))
        let ack = ClipBridgeCrypto.buildClipAck(key: keys.serverToClientKey, sequence: 7, status: 1)
        XCTAssertEqual(ack.count, 42)
        XCTAssertEqual(hex(ack), "1107000000000000000103F90BAA8D08CFEC6CFAFF5DB1841A9D44617F41CB6FD788B7DF3CFA79C0C42E")
        XCTAssertEqual(ClipBridgeCrypto.parseClipAck(ack, key: keys.serverToClientKey)?.sequence, 7)
        var forgedAck = ack
        forgedAck[10] ^= 1
        XCTAssertNil(ClipBridgeCrypto.parseClipAck(forgedAck, key: keys.serverToClientKey))
    }

    func testBase32RejectsInvalidTrailingBitsAndLength() throws {
        XCTAssertThrowsError(try ClipBridgeCrypto.parsePairingInput(String(repeating: "A", count: 27)))
        XCTAssertThrowsError(try ClipBridgeCrypto.parsePairingInput(String(repeating: "A", count: 25) + "B"))
    }

    func testMessageSizeLimit() {
        for size in [65536 + 64, 65536 + 65] {
            let receiver = ChunkReassembler()
            let payload = Data(repeating: 1, count: size)
            let chunks = ChunkCodec.split(messageID: 1, payload: payload, maxChunkBytes: 512)
            XCTAssertEqual(chunks.compactMap { receiver.append($0) }, size == 65600 ? [payload] : [])
        }
    }

    func testChunkCountLimit() {
        // Feed every chunk so an incomplete message cannot masquerade as rejection.
        for count: UInt16 in [5000, 5001] {
            let receiver = ChunkReassembler()
            for index in 0..<count {
                var chunk = Data([1, 0])
                chunk.appendLE(index)
                chunk.appendLE(count)
                chunk.append(1)
                let result = receiver.append(chunk)
                if index == 4999 && count == 5000 {
                    XCTAssertEqual(result?.count, 5000)
                } else {
                    XCTAssertNil(result)
                }
            }
        }
    }

    func testReassemblyTimeout() {
        let payload = Data(repeating: 1, count: 15)
        let chunks = ChunkCodec.split(messageID: 1, payload: payload, maxChunkBytes: 20)
        for elapsed in [20.0, 20.1] {
            var now = Date(timeIntervalSince1970: 0)
            let receiver = ChunkReassembler(clock: { now })
            XCTAssertNil(receiver.append(chunks[0]))
            now = now.addingTimeInterval(elapsed)
            XCTAssertEqual(receiver.append(chunks[1]), elapsed == 20 ? payload : nil)
        }
    }

    private func exchangeHello(_ client: ClientSession) throws -> SessionKeys {
        let hello = client.start()
        XCTAssertEqual(client.phase, .awaitingServerHello)
        XCTAssertEqual(hello.count, 83)
        XCTAssertEqual(hello.prefix(2), Data([1, 2]))
        let nonce = hello.subdata(in: 2..<18)
        let pub = Data(hello.dropFirst(18))
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: pub)
        let server = P256.KeyAgreement.PrivateKey()
        let serverPub = server.publicKey.x963Representation
        let shared = try server.sharedSecretFromKeyAgreement(with: peer)
        let keys = ClipBridgeCrypto.deriveSessionKeys(
            sharedSecret: shared.withUnsafeBytes { Data($0) }, psk: psk,
            clientNonce: nonce, serverNonce: sNonce)
        let transcript = ClipBridgeCrypto.buildHandshakeTranscript(
            clientNonce: nonce, clientPub: pub, serverNonce: sNonce, serverPub: serverPub)
        let tag = Data(HMAC<SHA256>.authenticationCode(for: transcript, using: keys.serverAuthKey))
        let serverHello = Data([2, 2]) + sNonce + serverPub + tag
        guard case .finish(let finish) = try client.receive(serverHello) else {
            throw ClientSession.Failure.invalidFrame
        }
        let expected = HMAC<SHA256>.authenticationCode(for: transcript + tag, using: keys.clientAuthKey)
        XCTAssertEqual(finish, Data([3]) + Data(expected))
        XCTAssertEqual(client.phase, .awaitingSessionReady)
        return keys
    }

    private func sendPayload(_ client: ClientSession) throws -> Data {
        let keys = try exchangeHello(client)
        let ready = ClipBridgeCrypto.buildSessionReady(key: keys.serverToClientKey)
        guard case .ready = try client.receive(ready) else {
            throw ClientSession.Failure.invalidFrame
        }
        XCTAssertEqual(client.phase, .authenticated)
        let payload = Data("hello".utf8)
        let frame = try client.encrypt(payload)
        let expected = try ClipBridgeCrypto.encryptClipPayload(
            key: keys.clientToServerKey, sequence: 1, plaintext: payload)
        XCTAssertEqual(frame, expected)
        XCTAssertEqual(client.pending, 1)
        return ClipBridgeCrypto.buildClipAck(key: keys.serverToClientKey, sequence: 1, status: 0)
    }

    func testClientSessionRoundTrip() throws {
        let client = ClientSession(psk: psk)
        let ack = try sendPayload(client)
        guard case .ack(let sequence, let status) = try client.receive(ack) else {
            return XCTFail("Expected ClipAck")
        }
        XCTAssertEqual(sequence, 1)
        XCTAssertEqual(status, 0)
        XCTAssertNil(client.pending)
        XCTAssertEqual(client.phase, .authenticated)
    }

    func testForgedSessionReady() throws {
        let client = ClientSession(psk: psk)
        let keys = try exchangeHello(client)
        var ready = ClipBridgeCrypto.buildSessionReady(key: keys.serverToClientKey)
        ready[2] ^= 1
        XCTAssertThrowsError(try client.receive(ready))
        XCTAssertEqual(client.phase, .idle)
    }

    func testForgedClipAck() throws {
        let client = ClientSession(psk: psk)
        var ack = try sendPayload(client)
        ack[10] ^= 1
        XCTAssertThrowsError(try client.receive(ack))
        XCTAssertEqual(client.phase, .idle)
        XCTAssertNil(client.pending)
    }

    func testWrongPhase() throws {
        let client = ClientSession(psk: psk)
        let keys = try exchangeHello(client)
        XCTAssertThrowsError(try client.encrypt(Data([1])))
        let ack = ClipBridgeCrypto.buildClipAck(key: keys.serverToClientKey, sequence: 1, status: 0)
        XCTAssertThrowsError(try client.receive(ack))
        XCTAssertEqual(client.phase, .idle)
    }

    func testReassemblySlidingIdleTimeout() {
        let payload = Data(repeating: 0x5A, count: 30)
        let chunks = ChunkCodec.split(messageID: 2, payload: payload, maxChunkBytes: 20)
        XCTAssertEqual(chunks.count, 3)

        var now = Date(timeIntervalSince1970: 0)
        let receiver = ChunkReassembler(clock: { now })
        XCTAssertNil(receiver.append(chunks[0]))
        now = now.addingTimeInterval(15)
        XCTAssertNil(receiver.append(chunks[1]))
        now = now.addingTimeInterval(15)
        XCTAssertEqual(receiver.append(chunks[2]), payload)

        now = Date(timeIntervalSince1970: 100)
        XCTAssertNil(receiver.append(chunks[0]))
        now = now.addingTimeInterval(15)
        XCTAssertNil(receiver.append(chunks[1]))
        now = now.addingTimeInterval(20.1)
        XCTAssertNil(receiver.append(chunks[2]))
    }

    func testEnglishErrorsContainNoCjk() {
        UserDefaults.standard.set("en", forKey: "clipbridge_lang")
        let samples = [
            ClipBridgeCryptoError.serverAuthenticationFailed.errorDescription ?? "",
            ClipBridgeCryptoError.payloadTooLarge.errorDescription ?? "",
            ClipBridgeCryptoError.invalidPairingCode("Invalid Base32 character.").errorDescription ?? "",
            AppStrings.t("Authenticated", "已认证"),
            AppStrings.t("Secure channel ready", "安全通道已就绪"),
        ]
        for text in samples {
            XCTAssertNil(
                text.range(of: "[\\u{4E00}-\\u{9FFF}\\u{3000}-\\u{303F}\\u{FF00}-\\u{FFEF}]", options: .regularExpression),
                "Unexpected CJK in English string: \(text)"
            )
        }
    }
}
