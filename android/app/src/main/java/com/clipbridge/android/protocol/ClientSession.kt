package com.clipbridge.android.protocol

import java.security.KeyPair
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey

sealed class ClientSessionEvent {
    data class SendClientFinish(val message: ByteArray) : ClientSessionEvent()
    object Authenticated : ClientSessionEvent()
    data class AckReceived(val sequence: Long, val clipboardWritten: Boolean) : ClientSessionEvent()
    data class SecurityFailure(val reason: String) : ClientSessionEvent()
    object Ignored : ClientSessionEvent()
}

/**
 * Pure, transport-agnostic CBv2 client handshake and encryption state machine.
 * Mirrors Windows `SecureSessionManager` so protocol logic is 100% unit-testable
 * without Android BLE hardware dependencies.
 */
class ClientSession(psk: ByteArray) {
    enum class Phase { IDLE, AWAITING_SERVER_HELLO, AWAITING_SESSION_READY, AUTHENTICATED }

    private val psk: ByteArray = psk.clone()
    private var phase: Phase = Phase.IDLE
    private var ephemeralKeyPair: KeyPair? = null
    private var clientNonce: ByteArray? = null
    private var sessionKeys: SessionKeys? = null
    private var nextSequence: Long = 1L
    private var pendingAckSequence: Long? = null

    val currentPhase: Phase get() = phase
    val isAuthenticated: Boolean get() = phase == Phase.AUTHENTICATED && sessionKeys != null
    val isAwaitingHandshake: Boolean
        get() = phase == Phase.AWAITING_SERVER_HELLO || phase == Phase.AWAITING_SESSION_READY

    fun beginHandshake(): ByteArray {
        reset()
        val kp = ClipBridgeCrypto.createEphemeralP256()
        val nonce = ClipBridgeCrypto.randomBytes(ClipBridgeCrypto.NONCE_LENGTH)
        val pubBytes = ClipBridgeCrypto.exportUncompressedP256PublicKey(kp.public as ECPublicKey)
        ephemeralKeyPair = kp
        clientNonce = nonce
        phase = Phase.AWAITING_SERVER_HELLO
        return ClipBridgeCrypto.buildClientHello(nonce, pubBytes)
    }

    fun handleServerMessage(message: ByteArray): ClientSessionEvent {
        if (message.isEmpty()) return ClientSessionEvent.Ignored
        return when (message[0]) {
            CBMessageType.SERVER_HELLO -> handleServerHello(message)
            CBMessageType.SESSION_READY -> handleSessionReady(message)
            CBMessageType.CLIP_ACK -> handleClipAck(message)
            else -> ClientSessionEvent.Ignored
        }
    }

    fun encryptClipboardText(text: String): Pair<Long, ByteArray> {
        val keys = sessionKeys
        if (!isAuthenticated || keys == null) {
            throw ClipBridgeCryptoException("Secure channel is not ready. Complete mutual authentication first.")
        }
        if (text.isEmpty()) {
            throw ClipBridgeCryptoException("No text to send")
        }
        val utf8 = text.toByteArray(Charsets.UTF_8)
        if (utf8.size > ClipBridgeCrypto.MAXIMUM_CLIPBOARD_BYTES) {
            throw ClipBridgeCryptoException("Text exceeds 64 KiB limit (currently ${utf8.size} bytes)")
        }
        val seq = nextSequence++
        val frame = ClipBridgeCrypto.encryptClipPayload(keys.clientToServerKey, seq, utf8)
        pendingAckSequence = seq
        return seq to frame
    }

    fun reset() {
        ephemeralKeyPair = null
        clientNonce = null
        sessionKeys?.wipe()
        sessionKeys = null
        nextSequence = 1L
        pendingAckSequence = null
        phase = Phase.IDLE
    }

    fun destroy() {
        reset()
        psk.fill(0)
    }

    private fun handleServerHello(message: ByteArray): ClientSessionEvent {
        val expectedLen = 1 + 1 + ClipBridgeCrypto.NONCE_LENGTH +
            ClipBridgeCrypto.UNCOMPRESSED_P256_LENGTH + ClipBridgeCrypto.HMAC_TAG_LENGTH
        val kp = ephemeralKeyPair
        val cNonce = clientNonce
        if (phase != Phase.AWAITING_SERVER_HELLO ||
            message.size != expectedLen ||
            message[1] != ClipBridgeCrypto.PROTOCOL_VERSION ||
            kp == null || cNonce == null
        ) {
            reset()
            return ClientSessionEvent.SecurityFailure("Malformed handshake response. Connection closed.")
        }

        val sNonceStart = 2
        val sPubStart = sNonceStart + ClipBridgeCrypto.NONCE_LENGTH
        val sTagStart = sPubStart + ClipBridgeCrypto.UNCOMPRESSED_P256_LENGTH
        val serverNonce = message.copyOfRange(sNonceStart, sPubStart)
        val serverPub = message.copyOfRange(sPubStart, sTagStart)
        val serverTag = message.copyOfRange(sTagStart, expectedLen)

        return try {
            val sharedSecret = ClipBridgeCrypto.deriveP256SharedSecret(kp.private as ECPrivateKey, serverPub)
            val clientPub = ClipBridgeCrypto.exportUncompressedP256PublicKey(kp.public as ECPublicKey)
            val transcript = ClipBridgeCrypto.buildHandshakeTranscript(cNonce, clientPub, serverNonce, serverPub)
            val derivedKeys = ClipBridgeCrypto.deriveSessionKeys(sharedSecret, psk, cNonce, serverNonce)
            sharedSecret.fill(0)

            if (!ClipBridgeCrypto.verifyServerTag(serverTag, transcript, derivedKeys.serverAuthKey)) {
                derivedKeys.wipe()
                reset()
                return ClientSessionEvent.SecurityFailure(
                    "Security validation failed: target computer authentication failed."
                )
            }

            sessionKeys = derivedKeys
            ephemeralKeyPair = null
            clientNonce = null
            phase = Phase.AWAITING_SESSION_READY

            val clientTag = ClipBridgeCrypto.computeClientAuthTag(derivedKeys.clientAuthKey, transcript, serverTag)
            ClientSessionEvent.SendClientFinish(ClipBridgeCrypto.buildClientFinish(clientTag))
        } catch (e: Exception) {
            reset()
            ClientSessionEvent.SecurityFailure("Handshake validation failed (${e.message}). Connection aborted.")
        }
    }

    private fun handleSessionReady(message: ByteArray): ClientSessionEvent {
        val keys = sessionKeys
        val status = keys?.let { ClipBridgeCrypto.verifySessionReady(it.serverToClientKey, message) }
        if (phase != Phase.AWAITING_SESSION_READY || status != 0x00.toByte() || keys == null) {
            reset()
            return ClientSessionEvent.SecurityFailure("Computer rejected the secure session request.")
        }
        phase = Phase.AUTHENTICATED
        return ClientSessionEvent.Authenticated
    }

    private fun handleClipAck(message: ByteArray): ClientSessionEvent {
        val keys = sessionKeys ?: return ClientSessionEvent.Ignored
        val ack = ClipBridgeCrypto.parseClipAck(keys.serverToClientKey, message)
            ?: return ClientSessionEvent.SecurityFailure("Clip acknowledgement authentication failed")
        if (ack.sequence != pendingAckSequence) return ClientSessionEvent.Ignored
        pendingAckSequence = null
        return ClientSessionEvent.AckReceived(ack.sequence, ack.status == 0x00.toByte())
    }
}
