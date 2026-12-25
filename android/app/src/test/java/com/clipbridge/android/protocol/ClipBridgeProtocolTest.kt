package com.clipbridge.android.protocol

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey

class ClipBridgeProtocolTest {

    @Test
    fun crossPlatformGoldenVector_matchesWindowsAndIos() {
        val psk = ByteArray(16) { (it + 1).toByte() } // 01..10
        val profile = ClipBridgeCrypto.deriveBleProfile(psk)

        assertEquals("ffaeb43f-eb6d-448d-b51f-e25af095e9b4", profile.serviceUuid.toString())
        assertEquals("7f9f7b99-da7d-45b7-823f-b2de21652499", profile.writeCharacteristicUuid.toString())
        assertEquals("2d492a76-7cec-4e64-a573-aa86b69ac938", profile.notifyCharacteristicUuid.toString())
        assertEquals("K-F762-E2F1", profile.keyFingerprint)

        val shared = ByteArray(32) { 0xAA.toByte() }
        val cNonce = ByteArray(16) { 0x11.toByte() }
        val sNonce = ByteArray(16) { 0x22.toByte() }
        val cPub = ByteArray(65) { i -> if (i == 0) 0x04 else 0x33 }
        val sPub = ByteArray(65) { i -> if (i == 0) 0x04 else 0x44 }

        val transcript = ClipBridgeCrypto.buildHandshakeTranscript(cNonce, cPub, sNonce, sPub)
        val keys = ClipBridgeCrypto.deriveSessionKeys(shared, psk, cNonce, sNonce)
        val sTag = ClipBridgeCrypto.computeServerAuthTag(keys.serverAuthKey, transcript)
        val cTag = ClipBridgeCrypto.computeClientAuthTag(keys.clientAuthKey, transcript, sTag)

        assertEquals(
            "4556DA6A27EB3E85C44D3DFBE413D1CD4B15CCE3AE44637BC40FB34D22EB7BA3",
            ClipBridgeCrypto.toUpperHex(keys.clientToServerKey)
        )
        assertEquals(
            "3340ECA86E0B86A4DCDC7872A8EAC26E09BCE15A147D0D409EE7E357D8171841",
            ClipBridgeCrypto.toUpperHex(sTag)
        )
        assertEquals(
            "1E6E9A721A331EA38C7C1BDA3857DACFA95B231DA9A12ABDF1245422739B4DE2",
            ClipBridgeCrypto.toUpperHex(cTag)
        )
        assertTrue(ClipBridgeCrypto.verifyServerTag(sTag, transcript, keys.serverAuthKey))
        assertEquals("4B4CD729CE2AFAFD7C5963F0EFB53DDBADC13D9CD4D68E665A70557C0B2937E9", ClipBridgeCrypto.toUpperHex(keys.serverToClientKey))
        val ready = ClipBridgeCrypto.buildSessionReady(keys.serverToClientKey)
        assertEquals(34, ready.size)
        assertEquals("040010DA0ADFBD19C1518B2D6B86CD8DA39A1367931624812E516EDC7DB1C0C8A3A6", ClipBridgeCrypto.toUpperHex(ready))
        assertEquals(0x00.toByte(), ClipBridgeCrypto.verifySessionReady(keys.serverToClientKey, ready))
        ready[2] = (ready[2].toInt() xor 1).toByte()
        assertEquals(null, ClipBridgeCrypto.verifySessionReady(keys.serverToClientKey, ready))
        val ack = ClipBridgeCrypto.buildClipAck(keys.serverToClientKey, 7, 1)
        assertEquals(42, ack.size)
        assertEquals("1107000000000000000103F90BAA8D08CFEC6CFAFF5DB1841A9D44617F41CB6FD788B7DF3CFA79C0C42E", ClipBridgeCrypto.toUpperHex(ack))
        assertEquals(7L, ClipBridgeCrypto.parseClipAck(keys.serverToClientKey, ack)?.sequence)
        ack[41] = (ack[41].toInt() xor 1).toByte()
        assertEquals(null, ClipBridgeCrypto.parseClipAck(keys.serverToClientKey, ack))
    }

    @Test
    fun pairingCodeRoundTrip_acceptsUriAndFormattedCode() {
        val psk = ByteArray(16) { (it * 7 + 3).toByte() }
        val formatted = ClipBridgeCrypto.formatPairingCode(psk)
        val raw = ClipBridgeCrypto.encodeBase32(psk)
        assertArrayEquals(psk, ClipBridgeCrypto.parsePairingInput(formatted))
        assertArrayEquals(psk, ClipBridgeCrypto.parsePairingInput("cb2://pair/$raw"))
        assertArrayEquals(psk, ClipBridgeCrypto.parsePairingInput("  CB2:$formatted  "))
        org.junit.Assert.assertThrows(ClipBridgeCryptoException::class.java) { ClipBridgeCrypto.parsePairingInput("A".repeat(27)) }
        val malformed = "A".repeat(25) + "B"
        org.junit.Assert.assertThrows(ClipBridgeCryptoException::class.java) { ClipBridgeCrypto.parsePairingInput(malformed) }
    }

    @Test
    fun ephemeralP256HandshakeAndAesGcm_roundTripAndTamperDetection() {
        val psk = ClipBridgeCrypto.randomBytes(16)
        val clientKp = ClipBridgeCrypto.createEphemeralP256()
        val serverKp = ClipBridgeCrypto.createEphemeralP256()

        val clientPub = ClipBridgeCrypto.exportUncompressedP256PublicKey(clientKp.public as ECPublicKey)
        val serverPub = ClipBridgeCrypto.exportUncompressedP256PublicKey(serverKp.public as ECPublicKey)
        assertEquals(65, clientPub.size)
        assertEquals(0x04.toByte(), clientPub[0])

        val clientSecret = ClipBridgeCrypto.deriveP256SharedSecret(clientKp.private as ECPrivateKey, serverPub)
        val serverSecret = ClipBridgeCrypto.deriveP256SharedSecret(serverKp.private as ECPrivateKey, clientPub)
        assertArrayEquals(clientSecret, serverSecret)

        val cNonce = ClipBridgeCrypto.randomBytes(16)
        val sNonce = ClipBridgeCrypto.randomBytes(16)
        val transcript = ClipBridgeCrypto.buildHandshakeTranscript(cNonce, clientPub, sNonce, serverPub)
        val keys = ClipBridgeCrypto.deriveSessionKeys(clientSecret, psk, cNonce, sNonce)
        val serverTag = ClipBridgeCrypto.computeServerAuthTag(keys.serverAuthKey, transcript)
        assertTrue(ClipBridgeCrypto.verifyServerTag(serverTag, transcript, keys.serverAuthKey))

        // Tampered server tag must fail verification (anti-hijacking)
        val badTag = serverTag.clone().apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
        assertFalse(ClipBridgeCrypto.verifyServerTag(badTag, transcript, keys.serverAuthKey))

        // Encrypt & decrypt Chinese + Emoji UTF-8 text
        val sample = "ClipBridge v2 离线蓝牙端到端加密测试 🔐✨ — Android <-> Windows".toByteArray(Charsets.UTF_8)
        val frame = ClipBridgeCrypto.encryptClipPayload(keys.clientToServerKey, 42L, sample)
        val (seq, plain) = ClipBridgeCrypto.decryptClipPayload(keys.clientToServerKey, frame)
        assertEquals(42L, seq)
        assertArrayEquals(sample, plain)

        // Chunk split & reassemble under both small (20B) and large (244B) MTU
        for (mtu in listOf(20, 244)) {
            val chunks = ChunkCodec.split(messageId = 7, payload = frame, maxChunkBytes = mtu)
            val reassembler = ChunkReassembler()
            var completed: ByteArray? = null
            for (chunk in chunks) {
                completed = reassembler.append(chunk)
            }
            assertNotNull(completed)
            assertArrayEquals(frame, completed)
        }
    }

    @Test
    fun clientSessionStateMachine_fullMutualAuthAndAntiSpoofing() {
        val psk = ClipBridgeCrypto.randomBytes(16)
        val client = ClientSession(psk)

        // 1. Client starts 1-RTT handshake
        val clientHello = client.beginHandshake()
        assertEquals(ClientSession.Phase.AWAITING_SERVER_HELLO, client.currentPhase)
        assertEquals(83, clientHello.size)
        val cNonce = clientHello.copyOfRange(2, 18)
        val cPub = clientHello.copyOfRange(18, 83)

        // 2. Simulated Windows server builds ServerHello
        val serverKp = ClipBridgeCrypto.createEphemeralP256()
        val sNonce = ClipBridgeCrypto.randomBytes(16)
        val sPub = ClipBridgeCrypto.exportUncompressedP256PublicKey(serverKp.public as ECPublicKey)
        val shared = ClipBridgeCrypto.deriveP256SharedSecret(serverKp.private as ECPrivateKey, cPub)
        val transcript = ClipBridgeCrypto.buildHandshakeTranscript(cNonce, cPub, sNonce, sPub)
        val serverKeys = ClipBridgeCrypto.deriveSessionKeys(shared, psk, cNonce, sNonce)
        val serverTag = ClipBridgeCrypto.computeServerAuthTag(serverKeys.serverAuthKey, transcript)

        val serverHello = ByteArray(115).apply {
            this[0] = CBMessageType.SERVER_HELLO
            this[1] = ClipBridgeCrypto.PROTOCOL_VERSION
            System.arraycopy(sNonce, 0, this, 2, 16)
            System.arraycopy(sPub, 0, this, 18, 65)
            System.arraycopy(serverTag, 0, this, 83, 32)
        }

        // 3. Spoofed server with wrong tag must be rejected immediately
        val spoofedClient = ClientSession(psk)
        spoofedClient.beginHandshake()
        val badHello = serverHello.clone().apply { this[83] = (this[83].toInt() xor 0xFF).toByte() }
        val badEvent = spoofedClient.handleServerMessage(badHello)
        assertTrue(badEvent is ClientSessionEvent.SecurityFailure)
        assertEquals(ClientSession.Phase.IDLE, spoofedClient.currentPhase)

        // 4. Legitimate server passes verification -> ClientFinish -> SessionReady
        val finishEvent = client.handleServerMessage(serverHello)
        assertTrue(finishEvent is ClientSessionEvent.SendClientFinish)
        val readyEvent = client.handleServerMessage(ClipBridgeCrypto.buildSessionReady(serverKeys.serverToClientKey))
        assertTrue(readyEvent is ClientSessionEvent.Authenticated)
        assertTrue(client.isAuthenticated)

        // 5. Encrypted send & ClipAck
        val (seq, frame) = client.encryptClipboardText("Hello ClipBridge 端到端测试")
        assertEquals(1L, seq)
        val (_, plain) = ClipBridgeCrypto.decryptClipPayload(serverKeys.clientToServerKey, frame)
        assertEquals("Hello ClipBridge 端到端测试", String(plain, Charsets.UTF_8))

        val ackFrame = ClipBridgeCrypto.buildClipAck(serverKeys.serverToClientKey, 1L, 0x00)
        val ackEvent = client.handleServerMessage(ackFrame)
        assertTrue(ackEvent is ClientSessionEvent.AckReceived && ackEvent.clipboardWritten)

        // 6. Reject concurrent send while awaiting ACK, and abort session on mismatched ACK sequence
        val (seq2, _) = client.encryptClipboardText("second")
        assertEquals(2L, seq2)
        org.junit.Assert.assertThrows(ClipBridgeCryptoException::class.java) {
            client.encryptClipboardText("concurrent-third")
        }
        val wrongSeqAck = ClipBridgeCrypto.buildClipAck(serverKeys.serverToClientKey, 99L, 0x00)
        val mismatchEvent = client.handleServerMessage(wrongSeqAck)
        assertTrue(mismatchEvent is ClientSessionEvent.SecurityFailure)
        assertEquals(ClientSession.Phase.IDLE, client.currentPhase)
    }

    @Test
    fun clientSession_forgedClipAckResetsSession() {
        val psk = ClipBridgeCrypto.randomBytes(16)
        val client = ClientSession(psk)
        val clientHello = client.beginHandshake()
        val cNonce = clientHello.copyOfRange(2, 18)
        val cPub = clientHello.copyOfRange(18, 83)

        val serverKp = ClipBridgeCrypto.createEphemeralP256()
        val sNonce = ClipBridgeCrypto.randomBytes(16)
        val sPub = ClipBridgeCrypto.exportUncompressedP256PublicKey(serverKp.public as ECPublicKey)
        val shared = ClipBridgeCrypto.deriveP256SharedSecret(serverKp.private as ECPrivateKey, cPub)
        val transcript = ClipBridgeCrypto.buildHandshakeTranscript(cNonce, cPub, sNonce, sPub)
        val serverKeys = ClipBridgeCrypto.deriveSessionKeys(shared, psk, cNonce, sNonce)
        val serverTag = ClipBridgeCrypto.computeServerAuthTag(serverKeys.serverAuthKey, transcript)
        val serverHello = ByteArray(115).apply {
            this[0] = CBMessageType.SERVER_HELLO
            this[1] = ClipBridgeCrypto.PROTOCOL_VERSION
            System.arraycopy(sNonce, 0, this, 2, 16)
            System.arraycopy(sPub, 0, this, 18, 65)
            System.arraycopy(serverTag, 0, this, 83, 32)
        }
        assertTrue(client.handleServerMessage(serverHello) is ClientSessionEvent.SendClientFinish)
        assertTrue(client.handleServerMessage(ClipBridgeCrypto.buildSessionReady(serverKeys.serverToClientKey)) is ClientSessionEvent.Authenticated)

        client.encryptClipboardText("hello")
        val ackFrame = ClipBridgeCrypto.buildClipAck(serverKeys.serverToClientKey, 1L, 0x00)
        val forgedAck = ackFrame.clone().apply { this[10] = (this[10].toInt() xor 1).toByte() }
        assertTrue(client.handleServerMessage(forgedAck) is ClientSessionEvent.SecurityFailure)
        assertEquals(ClientSession.Phase.IDLE, client.currentPhase)
    }

    @Test
    fun chunkReassemblyRejectsOversizeAndExpiresAfterTwentySeconds() {
        var now = 0L
        val receiver = ChunkReassembler { now }
        val limit = 64 * 1024 + 64
        val valid = ByteArray(limit)
        val parts = ChunkCodec.split(1, valid, 512)
        parts.dropLast(1).forEach { assertEquals(null, receiver.append(it)) }
        assertArrayEquals(valid, receiver.append(parts.last()))
        ChunkCodec.split(2, ByteArray(limit + 1), 512).forEach {
            assertEquals(null, receiver.append(it))
        }
        val pair = ChunkCodec.split(3, ByteArray(15), 20)
        assertEquals(null, receiver.append(pair.first()))
        now += 20_001L
        assertEquals(null, receiver.append(pair.last()))
        receiver.append(pair.first())
        now += 19_999L
        assertArrayEquals(ByteArray(15), receiver.append(pair.last()))
    }
}
