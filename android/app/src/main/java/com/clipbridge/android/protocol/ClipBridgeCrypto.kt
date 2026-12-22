package com.clipbridge.android.protocol

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class DerivedBleProfile(
    val serviceUuid: UUID,
    val writeCharacteristicUuid: UUID,
    val notifyCharacteristicUuid: UUID,
    val keyFingerprint: String
)

data class SessionKeys(
    val serverAuthKey: ByteArray,
    val clientAuthKey: ByteArray,
    val clientToServerKey: ByteArray,
    val serverToClientKey: ByteArray
) {
    fun wipe() {
        serverAuthKey.fill(0)
        clientAuthKey.fill(0)
        clientToServerKey.fill(0)
        serverToClientKey.fill(0)
    }
}

object CBMessageType {
    const val CLIENT_HELLO: Byte = 0x01
    const val SERVER_HELLO: Byte = 0x02
    const val CLIENT_FINISH: Byte = 0x03
    const val SESSION_READY: Byte = 0x04
    const val CLIP_PAYLOAD: Byte = 0x10
    const val CLIP_ACK: Byte = 0x11
}

object CBClipboardPayloadType {
    const val UTF8_TEXT: Byte = 0x01
}

data class ClipAck(
    val sequence: Long,
    val status: Byte
)

class ClipBridgeCryptoException(message: String, cause: Throwable? = null) : Exception(message, cause)

/**
 * CBv2 cryptographic protocol implementation.
 * Byte-for-byte compatible with Windows (.NET) and iOS (Swift CryptoKit) ClipBridge v2.
 */
object ClipBridgeCrypto {
    const val PROTOCOL_VERSION: Byte = 0x02
    const val PSK_LENGTH = 16
    const val NONCE_LENGTH = 16
    const val UNCOMPRESSED_P256_LENGTH = 65
    const val HMAC_TAG_LENGTH = 32
    const val AES_GCM_TAG_BITS = 128
    const val AES_GCM_TAG_LENGTH = 16
    const val AES_GCM_NONCE_LENGTH = 12
    const val MAXIMUM_CLIPBOARD_BYTES = 64 * 1024

    private val HKDF_SALT = "ClipBridge-v2-Salt".toByteArray(Charsets.US_ASCII)
    private val HANDSHAKE_DOMAIN = "CB2-HANDSHAKE".toByteArray(Charsets.US_ASCII)
    private val secureRandom = SecureRandom()

    fun parsePairingInput(input: String) = PairingCodeCodec.parse(input)

    fun formatPairingCode(psk: ByteArray): String {
        requirePsk(psk)
        return PairingCodeCodec.format(psk)
    }

    fun encodeBase32(data: ByteArray) = PairingCodeCodec.encode(data)

    fun deriveBleProfile(psk: ByteArray): DerivedBleProfile {
        requirePsk(psk)
        val serviceUuid = deriveRfc4122Uuid(psk, "cb2-ble-service-uuid")
        val writeUuid = deriveRfc4122Uuid(psk, "cb2-ble-write-uuid")
        val notifyUuid = deriveRfc4122Uuid(psk, "cb2-ble-notify-uuid")
        val fpBytes = hkdfSha256(psk, HKDF_SALT, "cb2-key-fingerprint".toByteArray(Charsets.US_ASCII), 4)
        val hex = toUpperHex(fpBytes)
        val fingerprint = "K-${hex.substring(0, 4)}-${hex.substring(4, 8)}"
        return DerivedBleProfile(serviceUuid, writeUuid, notifyUuid, fingerprint)
    }

    fun deriveRfc4122Uuid(psk: ByteArray, info: String): UUID {
        val bytes = hkdfSha256(psk, HKDF_SALT, info.toByteArray(Charsets.US_ASCII), 16)
        bytes[6] = ((bytes[6].toInt() and 0x0F) or 0x40).toByte() // Version 4
        bytes[8] = ((bytes[8].toInt() and 0x3F) or 0x80).toByte() // RFC 4122 variant
        val bb = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        val msb = bb.long
        val lsb = bb.long
        return UUID(msb, lsb)
    }

    fun randomBytes(count: Int): ByteArray {
        val out = ByteArray(count)
        secureRandom.nextBytes(out)
        return out
    }

    fun createEphemeralP256(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), secureRandom)
        return kpg.generateKeyPair()
    }

    fun exportUncompressedP256PublicKey(publicKey: ECPublicKey): ByteArray {
        val point = publicKey.w
        val result = ByteArray(UNCOMPRESSED_P256_LENGTH)
        result[0] = 0x04
        copyBigInt32(point.affineX, result, 1)
        copyBigInt32(point.affineY, result, 33)
        return result
    }

    fun deriveP256SharedSecret(localPrivateKey: ECPrivateKey, peerUncompressedPublicKey: ByteArray): ByteArray {
        if (peerUncompressedPublicKey.size != UNCOMPRESSED_P256_LENGTH || peerUncompressedPublicKey[0] != 0x04.toByte()) {
            throw ClipBridgeCryptoException("Invalid peer P-256 public key")
        }
        val x = BigInteger(1, peerUncompressedPublicKey.copyOfRange(1, 33))
        val y = BigInteger(1, peerUncompressedPublicKey.copyOfRange(33, 65))
        val ecSpec: ECParameterSpec = localPrivateKey.params
        val pubSpec = ECPublicKeySpec(ECPoint(x, y), ecSpec)
        val peerPublicKey = KeyFactory.getInstance("EC").generatePublic(pubSpec)

        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(localPrivateKey)
        ka.doPhase(peerPublicKey, true)
        val rawSecret = ka.generateSecret()
        return leftPad32(rawSecret)
    }

    fun buildClientHello(clientNonce: ByteArray, clientPubUncompressed: ByteArray): ByteArray {
        require(clientNonce.size == NONCE_LENGTH)
        require(clientPubUncompressed.size == UNCOMPRESSED_P256_LENGTH)
        val out = ByteArray(1 + 1 + NONCE_LENGTH + UNCOMPRESSED_P256_LENGTH)
        out[0] = CBMessageType.CLIENT_HELLO
        out[1] = PROTOCOL_VERSION
        System.arraycopy(clientNonce, 0, out, 2, NONCE_LENGTH)
        System.arraycopy(clientPubUncompressed, 0, out, 2 + NONCE_LENGTH, UNCOMPRESSED_P256_LENGTH)
        return out
    }

    fun buildClientFinish(clientTag: ByteArray): ByteArray {
        require(clientTag.size == HMAC_TAG_LENGTH)
        val out = ByteArray(1 + HMAC_TAG_LENGTH)
        out[0] = CBMessageType.CLIENT_FINISH
        System.arraycopy(clientTag, 0, out, 1, HMAC_TAG_LENGTH)
        return out
    }

    fun buildHandshakeTranscript(
        clientNonce: ByteArray,
        clientPub: ByteArray,
        serverNonce: ByteArray,
        serverPub: ByteArray
    ): ByteArray {
        val out = ByteArray(
            HANDSHAKE_DOMAIN.size + 1 + NONCE_LENGTH + UNCOMPRESSED_P256_LENGTH + NONCE_LENGTH + UNCOMPRESSED_P256_LENGTH
        )
        var offset = 0
        System.arraycopy(HANDSHAKE_DOMAIN, 0, out, offset, HANDSHAKE_DOMAIN.size)
        offset += HANDSHAKE_DOMAIN.size
        out[offset++] = PROTOCOL_VERSION
        System.arraycopy(clientNonce, 0, out, offset, NONCE_LENGTH)
        offset += NONCE_LENGTH
        System.arraycopy(clientPub, 0, out, offset, UNCOMPRESSED_P256_LENGTH)
        offset += UNCOMPRESSED_P256_LENGTH
        System.arraycopy(serverNonce, 0, out, offset, NONCE_LENGTH)
        offset += NONCE_LENGTH
        System.arraycopy(serverPub, 0, out, offset, UNCOMPRESSED_P256_LENGTH)
        return out
    }

    fun deriveSessionKeys(
        ecdhSharedSecret: ByteArray,
        psk: ByteArray,
        clientNonce: ByteArray,
        serverNonce: ByteArray
    ): SessionKeys {
        requirePsk(psk)
        val ikm = ByteArray(ecdhSharedSecret.size + psk.size)
        System.arraycopy(ecdhSharedSecret, 0, ikm, 0, ecdhSharedSecret.size)
        System.arraycopy(psk, 0, ikm, ecdhSharedSecret.size, psk.size)

        val salt = ByteArray(clientNonce.size + serverNonce.size)
        System.arraycopy(clientNonce, 0, salt, 0, clientNonce.size)
        System.arraycopy(serverNonce, 0, salt, clientNonce.size, serverNonce.size)

        return try {
            SessionKeys(
                serverAuthKey = hkdfSha256(ikm, salt, "cb2-server-auth".toByteArray(Charsets.US_ASCII), 32),
                clientAuthKey = hkdfSha256(ikm, salt, "cb2-client-auth".toByteArray(Charsets.US_ASCII), 32),
                clientToServerKey = hkdfSha256(ikm, salt, "cb2-c2s-aes256".toByteArray(Charsets.US_ASCII), 32),
                serverToClientKey = hkdfSha256(ikm, salt, "cb2-s2c-aes256".toByteArray(Charsets.US_ASCII), 32)
            )
        } finally {
            ikm.fill(0)
        }
    }

    fun computeServerAuthTag(serverAuthKey: ByteArray, transcript: ByteArray): ByteArray =
        hmacSha256(serverAuthKey, transcript)

    fun verifyServerTag(serverTag: ByteArray, transcript: ByteArray, serverAuthKey: ByteArray): Boolean {
        if (serverTag.size != HMAC_TAG_LENGTH) return false
        val expected = computeServerAuthTag(serverAuthKey, transcript)
        return MessageDigest.isEqual(expected, serverTag)
    }

    fun computeClientAuthTag(clientAuthKey: ByteArray, transcript: ByteArray, serverTag: ByteArray): ByteArray {
        val input = ByteArray(transcript.size + serverTag.size)
        System.arraycopy(transcript, 0, input, 0, transcript.size)
        System.arraycopy(serverTag, 0, input, transcript.size, serverTag.size)
        return hmacSha256(clientAuthKey, input)
    }

    fun encryptClipPayload(
        aesKey: ByteArray,
        sequence: Long,
        plaintext: ByteArray
    ): ByteArray {
        if (plaintext.size > MAXIMUM_CLIPBOARD_BYTES) {
            throw ClipBridgeCryptoException("Text exceeds 64 KiB")
        }
        val nonce = buildAesGcmNonce(sequence)
        val aad = buildClipAad(sequence, CBClipboardPayloadType.UTF8_TEXT)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(AES_GCM_TAG_BITS, nonce))
        cipher.updateAAD(aad)
        val cipherAndTag = cipher.doFinal(plaintext)

        val frame = ByteArray(aad.size + cipherAndTag.size)
        System.arraycopy(aad, 0, frame, 0, aad.size)
        System.arraycopy(cipherAndTag, 0, frame, aad.size, cipherAndTag.size)
        return frame
    }

    fun decryptClipPayload(aesKey: ByteArray, frame: ByteArray): Pair<Long, ByteArray> {
        if (frame.size < 10 + AES_GCM_TAG_LENGTH || frame[0] != CBMessageType.CLIP_PAYLOAD) {
            throw ClipBridgeCryptoException("Invalid encrypted frame")
        }
        val sequence = ByteBuffer.wrap(frame, 1, 8).order(ByteOrder.LITTLE_ENDIAN).long
        val aad = frame.copyOfRange(0, 10)
        val cipherAndTag = frame.copyOfRange(10, frame.size)
        val nonce = buildAesGcmNonce(sequence)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), GCMParameterSpec(AES_GCM_TAG_BITS, nonce))
        cipher.updateAAD(aad)
        val plaintext = cipher.doFinal(cipherAndTag)
        return sequence to plaintext
    }

    fun buildSessionReady(serverToClientKey: ByteArray, status: Byte = 0x00): ByteArray {
        val header = byteArrayOf(CBMessageType.SESSION_READY, status)
        return header + hmacSha256(serverToClientKey, header)
    }

    fun verifySessionReady(serverToClientKey: ByteArray, message: ByteArray): Byte? {
        if (message.size != 2 + HMAC_TAG_LENGTH || message[0] != CBMessageType.SESSION_READY) return null
        val expected = hmacSha256(serverToClientKey, message.copyOfRange(0, 2))
        return if (MessageDigest.isEqual(expected, message.copyOfRange(2, message.size))) message[1] else null
    }

    fun buildClipAck(serverToClientKey: ByteArray, sequence: Long, status: Byte): ByteArray {
        val header = ByteArray(10)
        header[0] = CBMessageType.CLIP_ACK
        ByteBuffer.wrap(header, 1, 8).order(ByteOrder.LITTLE_ENDIAN).putLong(sequence)
        header[9] = status
        return header + hmacSha256(serverToClientKey, header)
    }

    fun parseClipAck(serverToClientKey: ByteArray, message: ByteArray): ClipAck? {
        if (message.size != 10 + HMAC_TAG_LENGTH || message[0] != CBMessageType.CLIP_ACK) return null
        val expected = hmacSha256(serverToClientKey, message.copyOfRange(0, 10))
        if (!MessageDigest.isEqual(expected, message.copyOfRange(10, message.size))) return null
        val seq = ByteBuffer.wrap(message, 1, 8).order(ByteOrder.LITTLE_ENDIAN).long
        if (message[9] != 0x00.toByte() && message[9] != 0x01.toByte()) return null
        return ClipAck(sequence = seq, status = message[9])
    }

    /** RFC 5869 HKDF-SHA256 */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val actualSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val prk = hmacSha256(actualSalt, ikm)
        val okm = ByteArray(length)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        try {
        while (offset < length) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            val copyLen = minOf(t.size, length - offset)
            System.arraycopy(t, 0, okm, offset, copyLen)
            offset += copyLen
            counter++
        }
        return okm
        } finally {
            prk.fill(0)
            t.fill(0)
        }
    }

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun buildAesGcmNonce(sequence: Long): ByteArray {
        val nonce = ByteArray(AES_GCM_NONCE_LENGTH)
        ByteBuffer.wrap(nonce, 4, 8).order(ByteOrder.LITTLE_ENDIAN).putLong(sequence)
        return nonce
    }

    private fun buildClipAad(sequence: Long, payloadType: Byte): ByteArray {
        val aad = ByteArray(10)
        aad[0] = CBMessageType.CLIP_PAYLOAD
        ByteBuffer.wrap(aad, 1, 8).order(ByteOrder.LITTLE_ENDIAN).putLong(sequence)
        aad[9] = payloadType
        return aad
    }

    private fun copyBigInt32(value: BigInteger, dest: ByteArray, destOffset: Int) {
        val raw = value.toByteArray()
        val srcStart = if (raw.size > 32 && raw[0] == 0.toByte()) raw.size - 32 else 0
        val copyLen = raw.size - srcStart
        if (copyLen > 32) {
            throw ClipBridgeCryptoException("Invalid P-256 coordinate length")
        }
        System.arraycopy(raw, srcStart, dest, destOffset + (32 - copyLen), copyLen)
    }

    private fun leftPad32(input: ByteArray): ByteArray {
        if (input.size == 32) return input
        if (input.size > 32) {
            return input.copyOfRange(input.size - 32, input.size)
        }
        val padded = ByteArray(32)
        System.arraycopy(input, 0, padded, 32 - input.size, input.size)
        return padded
    }

    private fun requirePsk(psk: ByteArray) {
        if (psk.size != PSK_LENGTH) {
            throw ClipBridgeCryptoException("PSK must be 16 bytes")
        }
    }

    fun toUpperHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02X".format(it) }
}
