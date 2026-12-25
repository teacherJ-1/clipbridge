import CryptoKit
import Foundation

final class ClientSession {
    enum Phase { case idle, awaitingServerHello, awaitingSessionReady, authenticated }
    enum Event { case finish(Data), ready, ack(UInt64, UInt8) }
    enum Failure: Error { case invalidFrame }
    private(set) var phase = Phase.idle
    private var ephemeralPrivateKey: P256.KeyAgreement.PrivateKey?
    private var clientNonce: Data?
    private var sessionKeys: SessionKeys?
    private var nextSequence: UInt64 = 1
    private(set) var pending: UInt64?
    private var psk: Data

    init(psk: Data) { self.psk = psk }

    deinit {
        reset()
        if !psk.isEmpty {
            psk.resetBytes(in: psk.startIndex..<psk.endIndex)
        }
    }

    func start() -> Data {
        reset()
        let priv = P256.KeyAgreement.PrivateKey()
        let nonce = ClipBridgeCrypto.randomBytes(count: ClipBridgeCrypto.nonceLength)
        ephemeralPrivateKey = priv
        clientNonce = nonce
        phase = .awaitingServerHello
        return Data([CBMessageType.clientHello.rawValue, ClipBridgeCrypto.protocolVersion])
            + nonce + priv.publicKey.x963Representation
    }

    private func reset() {
        phase = .idle
        sessionKeys = nil
        if let range = clientNonce.map({ $0.startIndex..<$0.endIndex }), !range.isEmpty {
            clientNonce?.resetBytes(in: range)
        }
        clientNonce = nil
        ephemeralPrivateKey = nil
        nextSequence = 1
        pending = nil
    }

    func encrypt(_ bytes: Data) throws -> Data {
        guard phase == .authenticated, let keys = sessionKeys, pending == nil,
              !bytes.isEmpty, nextSequence < UInt64.max else { throw Failure.invalidFrame }
        let frame = try ClipBridgeCrypto.encryptClipPayload(key: keys.clientToServerKey,
                                                          sequence: nextSequence, plaintext: bytes)
        pending = nextSequence
        nextSequence += 1
        return frame
    }

    func cancelPending() { pending = nil }

    func receive(_ frame: Data) throws -> Event {
        let message = Data(frame)
        do {
            if phase == .awaitingServerHello && message.first == CBMessageType.serverHello.rawValue {
                return .finish(try finish(message))
            }
            guard let key = sessionKeys?.serverToClientKey else { throw Failure.invalidFrame }
            if phase == .awaitingSessionReady,
               ClipBridgeCrypto.verifySessionReady(message, key: key) == 0 {
                phase = .authenticated
                return .ready
            }
            guard phase == .authenticated,
                  let ack = ClipBridgeCrypto.parseClipAck(message, key: key),
                  ack.sequence == pending else { throw Failure.invalidFrame }
            pending = nil
            return .ack(ack.sequence, ack.status)
        } catch {
            reset()
            throw error
        }
    }

    private func finish(_ message: Data) throws -> Data {
        let expectedLen = 1 + 1 + ClipBridgeCrypto.nonceLength + ClipBridgeCrypto.uncompressedP256Length + ClipBridgeCrypto.hmacTagLength
        guard message.count == expectedLen,
              message[1] == ClipBridgeCrypto.protocolVersion,
              let priv = ephemeralPrivateKey,
              let cNonce = clientNonce,
              phase == .awaitingServerHello else {
            throw Failure.invalidFrame
        }

        let sNonceStart = 2
        let sPubStart = sNonceStart + ClipBridgeCrypto.nonceLength
        let sTagStart = sPubStart + ClipBridgeCrypto.uncompressedP256Length

        let serverNonce = message.subdata(in: sNonceStart..<sPubStart)
        let serverPubData = message.subdata(in: sPubStart..<sTagStart)
        let serverTag = message.subdata(in: sTagStart..<expectedLen)

        do {
            let serverPub = try P256.KeyAgreement.PublicKey(x963Representation: serverPubData)
            let sharedSecretObj = try priv.sharedSecretFromKeyAgreement(with: serverPub)
            var sharedSecret = sharedSecretObj.withUnsafeBytes { Data($0) }
            defer {
                if !sharedSecret.isEmpty {
                    sharedSecret.resetBytes(in: sharedSecret.startIndex..<sharedSecret.endIndex)
                }
            }

            let transcript = ClipBridgeCrypto.buildHandshakeTranscript(
                clientNonce: cNonce,
                clientPub: priv.publicKey.x963Representation,
                serverNonce: serverNonce,
                serverPub: serverPubData
            )

            let derivedKeys = ClipBridgeCrypto.deriveSessionKeys(
                sharedSecret: sharedSecret,
                psk: psk,
                clientNonce: cNonce,
                serverNonce: serverNonce
            )

            // Anti-Hijacking: verify Windows truly possesses the offline PSK BEFORE ever trusting it!
            guard ClipBridgeCrypto.verifyServerTag(serverTag, transcript: transcript, key: derivedKeys.serverAuthKey) else {
                throw Failure.invalidFrame
            }

            sessionKeys = derivedKeys
            ephemeralPrivateKey = nil
            if let range = clientNonce.map({ $0.startIndex..<$0.endIndex }), !range.isEmpty {
                clientNonce?.resetBytes(in: range)
            }
            clientNonce = nil

            let clientTag = ClipBridgeCrypto.computeClientTag(
                transcript: transcript,
                serverTag: serverTag,
                key: derivedKeys.clientAuthKey
            )

            var finish = Data()
            finish.append(CBMessageType.clientFinish.rawValue)
            finish.append(clientTag)
            phase = .awaitingSessionReady
            return finish
        }
    }
}
