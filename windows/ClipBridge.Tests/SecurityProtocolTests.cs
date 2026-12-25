using System.Security.Cryptography;
using System.Text;
using ClipBridge.Protocol;
using ClipBridge.UI;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace ClipBridge.Tests;

[TestClass]
public sealed partial class SecurityProtocolTests
{
    [TestMethod]
    public void PairingCode_RoundTrip_And_DerivedProfile_IsDeterministic()
    {
        var psk = new byte[] { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE };
        var code = ClipBridgeCrypto.FormatPairingCode(psk);
        var uri = ClipBridgeCrypto.FormatPairingUri(psk);

        CollectionAssert.AreEqual(psk, ClipBridgeCrypto.ParsePairingInput(code));
        CollectionAssert.AreEqual(psk, ClipBridgeCrypto.ParsePairingInput(uri));
        CollectionAssert.AreEqual(psk, ClipBridgeCrypto.ParsePairingInput("CB2:" + ClipBridgeCrypto.EncodeBase32(psk)));
        CollectionAssert.AreEqual(psk, ClipBridgeCrypto.ParsePairingInput("  " + code.ToLowerInvariant().Replace("-", " ") + "  "));

        var p1 = ClipBridgeCrypto.DeriveBleProfile(psk);
        var p2 = ClipBridgeCrypto.DeriveBleProfile(psk);
        Assert.AreEqual(p1, p2);
        Assert.AreNotEqual(p1.ServiceId, p1.WriteCharacteristicId);
        Assert.AreNotEqual(p1.WriteCharacteristicId, p1.NotifyCharacteristicId);
        Assert.IsTrue(p1.KeyFingerprint.StartsWith("K-", StringComparison.Ordinal));

        // Verify RFC 4122 v4 nibble ('4') and variant nibble ('8','9','A','B')
        var svcStr = p1.ServiceId.ToString("D").ToUpperInvariant();
        Assert.AreEqual('4', svcStr[14]);
        Assert.IsTrue("89AB".Contains(svcStr[19]));

        // Different PSK produces completely different BLE UUIDs (anti-fingerprinting)
        var otherPsk = ClipBridgeCrypto.GeneratePsk();
        var otherProfile = ClipBridgeCrypto.DeriveBleProfile(otherPsk);
        Assert.AreNotEqual(p1.ServiceId, otherProfile.ServiceId);
    }

    [TestMethod]
    public void EndToEnd_MutualAuthHandshake_And_LargeUtf8Clipboard_WorksAcrossSmallAndLargeMtu()
    {
        var psk = ClipBridgeCrypto.GeneratePsk();
        var server = new SecureSessionManager(psk);

        // Simulate client side at small MTU (20 bytes) for handshake and large MTU (244 bytes) for clipboard
        var keys = PerformClientHandshake(server, "iphone-1", psk, maxChunkBytes: 20);

        var samples = new[]
        {
            "Hello Windows! 你好，离线蓝牙安全剪贴板 🔐🚀",
            new string('A', 40 * 1024) + "中文结尾✅"
        };

        ulong seq = 1;
        ushort msgId = 10;
        foreach (var text in samples)
        {
            var utf8 = Encoding.UTF8.GetBytes(text);
            var frame = ClipBridgeCrypto.EncryptClipPayload(keys.ClientToServerKey, seq, ClipboardPayloadType.Utf8Text, utf8);
            var chunks = ChunkCodec.Split(msgId++, frame, maxChunkBytes: 244);

            SessionProcessResult? finalResult = null;
            foreach (var chunk in chunks)
            {
                finalResult = server.ProcessIncomingChunk("iphone-1", chunk);
                Assert.IsTrue(finalResult.Accepted);
            }

            Assert.IsNotNull(finalResult);
            Assert.AreEqual(text, finalResult.ReceivedText);
            Assert.AreEqual(seq, finalResult.ReceivedSequence);
            var ack = server.BuildAuthenticatedClipAck("iphone-1", seq, 0x00);
            Assert.IsNotNull(ack);
            Assert.AreEqual(42, ack.Length);
            Assert.IsTrue(ClipBridgeCrypto.TryVerifyClipAck(keys.ServerToClientKey, ack, out var ackSequence, out var ackStatus));
            Assert.AreEqual(seq, ackSequence);
            Assert.AreEqual((byte)0, ackStatus);
            seq++;
        }
    }

    [TestMethod]
    public void AntiHijacking_FakePcSpoofing_ClientRejectsWrongPskServerHello()
    {
        var realPsk = ClipBridgeCrypto.GeneratePsk();
        var fakeServerPsk = ClipBridgeCrypto.GeneratePsk();
        var fakeServer = new SecureSessionManager(fakeServerPsk);

        var (clientEcdh, clientPub) = ClipBridgeCrypto.CreateEphemeralP256();
        using (clientEcdh)
        {
            var clientNonce = new byte[ClipBridgeCrypto.NonceLength];
            RandomNumberGenerator.Fill(clientNonce);
            var clientHello = BuildClientHello(clientNonce, clientPub);

            var serverResp = SendSingleMessage(fakeServer, "iphone-victim", clientHello, maxChunkBytes: 180);
            Assert.IsTrue(serverResp.Accepted);
            Assert.IsNotNull(serverResp.ResponseMessage);

            var serverHello = serverResp.ResponseMessage;
            var serverNonce = serverHello.AsSpan(2, ClipBridgeCrypto.NonceLength);
            var serverPub = serverHello.AsSpan(2 + ClipBridgeCrypto.NonceLength, ClipBridgeCrypto.UncompressedP256PublicKeyLength);
            var serverTag = serverHello.AsSpan(2 + ClipBridgeCrypto.NonceLength + ClipBridgeCrypto.UncompressedP256PublicKeyLength, ClipBridgeCrypto.HmacTagLength);

            var sharedSecret = ClipBridgeCrypto.DeriveP256SharedSecret(clientEcdh, serverPub);
            var transcript = ClipBridgeCrypto.BuildHandshakeTranscript(clientNonce, clientPub, serverNonce, serverPub);
            var clientKeys = ClipBridgeCrypto.DeriveSessionKeys(sharedSecret, realPsk, clientNonce, serverNonce);
            var expectedServerTag = ClipBridgeCrypto.ComputeServerAuthTag(clientKeys.ServerAuthKey, transcript);

            Assert.IsFalse(ClipBridgeCrypto.FixedTimeEquals(serverTag, expectedServerTag), "Client MUST detect spoofed Windows server!");
        }
    }

    [TestMethod]
    public void AntiHijacking_RogueClient_WrongPsk_CannotInjectClipboard()
    {
        var realPsk = ClipBridgeCrypto.GeneratePsk();
        var roguePsk = ClipBridgeCrypto.GeneratePsk();
        var server = new SecureSessionManager(realPsk);

        var (clientEcdh, clientPub) = ClipBridgeCrypto.CreateEphemeralP256();
        using (clientEcdh)
        {
            var clientNonce = new byte[ClipBridgeCrypto.NonceLength];
            RandomNumberGenerator.Fill(clientNonce);
            var serverResp = SendSingleMessage(server, "rogue-phone", BuildClientHello(clientNonce, clientPub), 180);
            Assert.IsNotNull(serverResp.ResponseMessage);

            // Rogue client uses wrong PSK to compute ClientFinish
            var serverHello = serverResp.ResponseMessage;
            var serverNonce = serverHello.AsSpan(2, ClipBridgeCrypto.NonceLength);
            var serverPub = serverHello.AsSpan(2 + ClipBridgeCrypto.NonceLength, ClipBridgeCrypto.UncompressedP256PublicKeyLength);
            var serverTag = serverHello.AsSpan(2 + ClipBridgeCrypto.NonceLength + ClipBridgeCrypto.UncompressedP256PublicKeyLength, ClipBridgeCrypto.HmacTagLength);

            var sharedSecret = ClipBridgeCrypto.DeriveP256SharedSecret(clientEcdh, serverPub);
            var transcript = ClipBridgeCrypto.BuildHandshakeTranscript(clientNonce, clientPub, serverNonce, serverPub);
            var rogueKeys = ClipBridgeCrypto.DeriveSessionKeys(sharedSecret, roguePsk, clientNonce, serverNonce);
            var rogueClientTag = ClipBridgeCrypto.ComputeClientAuthTag(rogueKeys.ClientAuthKey, transcript, serverTag);

            var finish = new byte[1 + ClipBridgeCrypto.HmacTagLength];
            finish[0] = (byte)MessageType.ClientFinish;
            rogueClientTag.CopyTo(finish.AsSpan(1));

            var finishResp = SendSingleMessage(server, "rogue-phone", finish, 180);
            Assert.IsFalse(finishResp.Accepted);
            Assert.AreEqual(0, server.AuthenticatedSessionCount);

            // Attempt to write clipboard anyway must fail
            var fakeClip = ClipBridgeCrypto.EncryptClipPayload(rogueKeys.ClientToServerKey, 1, ClipboardPayloadType.Utf8Text, Encoding.UTF8.GetBytes("evil"));
            var clipResp = SendSingleMessage(server, "rogue-phone", fakeClip, 180);
            Assert.IsFalse(clipResp.Accepted);
            Assert.IsNull(clipResp.ReceivedText);
        }
    }

    [TestMethod]
    public void AntiHijacking_ReplayAndTampering_AreRejected()
    {
        var psk = ClipBridgeCrypto.GeneratePsk();
        var server = new SecureSessionManager(psk);
        var keys = PerformClientHandshake(server, "iphone-1", psk, maxChunkBytes: 180);

        var frame1 = ClipBridgeCrypto.EncryptClipPayload(keys.ClientToServerKey, 1, ClipboardPayloadType.Utf8Text, Encoding.UTF8.GetBytes("secret-1"));
        var ok = SendSingleMessage(server, "iphone-1", frame1, 180);
        Assert.IsTrue(ok.Accepted);
        Assert.AreEqual("secret-1", ok.ReceivedText);

        // Replay exact same frame -> MUST reject
        var replay = SendSingleMessage(server, "iphone-1", frame1, 180);
        Assert.IsFalse(replay.Accepted);
        Assert.IsNull(replay.ReceivedText);

        // Tamper 1 bit in ciphertext of seq=2 -> MUST reject
        var frame2 = ClipBridgeCrypto.EncryptClipPayload(keys.ClientToServerKey, 2, ClipboardPayloadType.Utf8Text, Encoding.UTF8.GetBytes("secret-2"));
        frame2[12] ^= 0x01;
        var tampered = SendSingleMessage(server, "iphone-1", frame2, 180);
        Assert.IsFalse(tampered.Accepted);
        Assert.IsNull(tampered.ReceivedText);
    }

    [TestMethod]
    public void AntiProbing_BruteForceLockout_BlocksAttackerFor60Seconds()
    {
        var now = DateTimeOffset.UtcNow;
        var psk = ClipBridgeCrypto.GeneratePsk();
        var server = new SecureSessionManager(psk, () => now);

        // Send 5 invalid probe packets
        SessionProcessResult? last = null;
        for (int i = 0; i < 5; i++)
        {
            last = server.ProcessIncomingChunk("scanner-bot", new byte[] { 0xFF, 0x00, 0x01 });
            Assert.IsFalse(last.Accepted);
        }

        Assert.IsNotNull(last);
        Assert.IsTrue(last.IsLockedOut, "5th failure should trigger 60s lockout.");

        // 30s later: still locked out even if sending well-formed ClientHello
        now = now.AddSeconds(30);
        var (_, pub) = ClipBridgeCrypto.CreateEphemeralP256();
        var hello = BuildClientHello(new byte[16], pub);
        var blocked = SendSingleMessage(server, "scanner-bot", hello, 180);
        Assert.IsFalse(blocked.Accepted);
        Assert.IsTrue(blocked.IsLockedOut);

        // 61s after lockout: unblocked
        now = now.AddSeconds(35);
        var unblocked = SendSingleMessage(server, "scanner-bot", hello, 180);
        Assert.IsTrue(unblocked.Accepted);
    }

    [TestMethod]
    public void QrCodeGenerator_GeneratesValidVersion3MatrixForPairingUri()
    {
        var psk = ClipBridgeCrypto.GeneratePsk();
        var uri = ClipBridgeCrypto.FormatPairingUri(psk); // 37 ASCII bytes ("cb2://pair/" + 26 Base32 chars) -> Version 3 (29x29)
        Assert.AreEqual(37, uri.Length);
        var matrix = QrCodeGenerator.Encode(uri);

        Assert.AreEqual(29, matrix.GetLength(0));
        Assert.AreEqual(29, matrix.GetLength(1));

        // Verify top-left finder pattern center (3,3) is dark and ring distance 2 is light
        Assert.IsTrue(matrix[3, 3]);
        Assert.IsFalse(matrix[1, 1]);
        Assert.IsTrue(matrix[0, 0]);

        // Verify always-dark module at (size - 8, 8) = (21, 8)
        Assert.IsTrue(matrix[21, 8]);

        // Verify bitmap renders cleanly
        using var bmp = QrCodeGenerator.RenderBitmap(uri, pixelsPerModule: 4, quietZoneModules: 2);
        Assert.AreEqual((29 + 8) * 4, bmp.Width);
        Assert.AreEqual((29 + 8) * 4, bmp.Height);
    }

    private static byte[] BuildClientHello(byte[] clientNonce, byte[] clientPub)
    {
        var msg = new byte[1 + 1 + ClipBridgeCrypto.NonceLength + ClipBridgeCrypto.UncompressedP256PublicKeyLength];
        msg[0] = (byte)MessageType.ClientHello;
        msg[1] = ClipBridgeCrypto.ProtocolVersion;
        clientNonce.CopyTo(msg.AsSpan(2));
        clientPub.CopyTo(msg.AsSpan(2 + ClipBridgeCrypto.NonceLength));
        return msg;
    }

    private static SessionKeys PerformClientHandshake(SecureSessionManager server, string deviceId, byte[] psk, int maxChunkBytes, Action? beforeFinish = null, bool expectTimeout = false)
    {
        var (clientEcdh, clientPub) = ClipBridgeCrypto.CreateEphemeralP256();
        using (clientEcdh)
        {
            var clientNonce = new byte[ClipBridgeCrypto.NonceLength];
            RandomNumberGenerator.Fill(clientNonce);

            var resp1 = SendSingleMessage(server, deviceId, BuildClientHello(clientNonce, clientPub), maxChunkBytes);
            Assert.IsTrue(resp1.Accepted);
            Assert.IsNotNull(resp1.ResponseMessage);

            var serverHello = resp1.ResponseMessage;
            Assert.AreEqual((byte)MessageType.ServerHello, serverHello[0]);
            var serverNonce = serverHello.AsSpan(2, ClipBridgeCrypto.NonceLength);
            var serverPub = serverHello.AsSpan(2 + ClipBridgeCrypto.NonceLength, ClipBridgeCrypto.UncompressedP256PublicKeyLength);
            var serverTag = serverHello.AsSpan(2 + ClipBridgeCrypto.NonceLength + ClipBridgeCrypto.UncompressedP256PublicKeyLength, ClipBridgeCrypto.HmacTagLength);

            var sharedSecret = ClipBridgeCrypto.DeriveP256SharedSecret(clientEcdh, serverPub);
            var transcript = ClipBridgeCrypto.BuildHandshakeTranscript(clientNonce, clientPub, serverNonce, serverPub);
            var keys = ClipBridgeCrypto.DeriveSessionKeys(sharedSecret, psk, clientNonce, serverNonce);

            var expectedServerTag = ClipBridgeCrypto.ComputeServerAuthTag(keys.ServerAuthKey, transcript);
            Assert.IsTrue(ClipBridgeCrypto.FixedTimeEquals(serverTag, expectedServerTag));

            var clientTag = ClipBridgeCrypto.ComputeClientAuthTag(keys.ClientAuthKey, transcript, serverTag);
            var finish = new byte[1 + ClipBridgeCrypto.HmacTagLength];
            finish[0] = (byte)MessageType.ClientFinish;
            clientTag.CopyTo(finish.AsSpan(1));

            beforeFinish?.Invoke();
            var resp2 = SendSingleMessage(server, deviceId, finish, maxChunkBytes);
            if (expectTimeout)
            {
                Assert.IsFalse(resp2.Accepted);
                Assert.IsNull(resp2.ResponseMessage);
                return keys;
            }
            Assert.IsTrue(resp2.Accepted);
            Assert.IsNotNull(resp2.ResponseMessage);
            Assert.AreEqual((byte)MessageType.SessionReady, resp2.ResponseMessage[0]);
            Assert.AreEqual(0x00, resp2.ResponseMessage[1]);
            Assert.AreEqual(34, resp2.ResponseMessage.Length);
            Assert.IsTrue(ClipBridgeCrypto.VerifySessionReady(keys.ServerToClientKey, resp2.ResponseMessage, out var readyStatus));
            Assert.AreEqual((byte)0, readyStatus);
            return keys;
        }
    }

    [TestMethod]
    public void CrossPlatformGoldenVector_MatchesAndroidAndIosSpecification()
    {
        var psk = new byte[16];
        for (int i = 0; i < 16; i++) psk[i] = (byte)(i + 1);

        var profile = ClipBridgeCrypto.DeriveBleProfile(psk);
        Assert.AreEqual(Guid.Parse("ffaeb43f-eb6d-448d-b51f-e25af095e9b4"), profile.ServiceId);
        Assert.AreEqual(Guid.Parse("7f9f7b99-da7d-45b7-823f-b2de21652499"), profile.WriteCharacteristicId);
        Assert.AreEqual(Guid.Parse("2d492a76-7cec-4e64-a573-aa86b69ac938"), profile.NotifyCharacteristicId);
        Assert.AreEqual("K-F762-E2F1", profile.KeyFingerprint);

        var shared = Enumerable.Repeat((byte)0xAA, 32).ToArray();
        var cNonce = Enumerable.Repeat((byte)0x11, 16).ToArray();
        var sNonce = Enumerable.Repeat((byte)0x22, 16).ToArray();
        var cPub = new byte[65];
        var sPub = new byte[65];
        Array.Fill(cPub, (byte)0x33); cPub[0] = 0x04;
        Array.Fill(sPub, (byte)0x44); sPub[0] = 0x04;

        var transcript = ClipBridgeCrypto.BuildHandshakeTranscript(cNonce, cPub, sNonce, sPub);
        var keys = ClipBridgeCrypto.DeriveSessionKeys(shared, psk, cNonce, sNonce);
        var sTag = ClipBridgeCrypto.ComputeServerAuthTag(keys.ServerAuthKey, transcript);
        var cTag = ClipBridgeCrypto.ComputeClientAuthTag(keys.ClientAuthKey, transcript, sTag);

        Assert.AreEqual("4556DA6A27EB3E85C44D3DFBE413D1CD4B15CCE3AE44637BC40FB34D22EB7BA3", Convert.ToHexString(keys.ClientToServerKey));
        Assert.AreEqual("3340ECA86E0B86A4DCDC7872A8EAC26E09BCE15A147D0D409EE7E357D8171841", Convert.ToHexString(sTag));
        Assert.AreEqual("1E6E9A721A331EA38C7C1BDA3857DACFA95B231DA9A12ABDF1245422739B4DE2", Convert.ToHexString(cTag));
        Assert.AreEqual("4B4CD729CE2AFAFD7C5963F0EFB53DDBADC13D9CD4D68E665A70557C0B2937E9", Convert.ToHexString(keys.ServerToClientKey));
        var ready = ClipBridgeCrypto.BuildSessionReady(keys.ServerToClientKey);
        Assert.AreEqual(34, ready.Length);
        Assert.AreEqual("040010DA0ADFBD19C1518B2D6B86CD8DA39A1367931624812E516EDC7DB1C0C8A3A6", Convert.ToHexString(ready));
        Assert.IsTrue(ClipBridgeCrypto.VerifySessionReady(keys.ServerToClientKey, ready, out var readyStatus));
        Assert.AreEqual((byte)0, readyStatus);
        ready[1] = 0x7F;
        Assert.IsFalse(ClipBridgeCrypto.VerifySessionReady(keys.ServerToClientKey, ready, out var forgedStatus));
        Assert.AreEqual((byte)0, forgedStatus);
        var ack = ClipBridgeCrypto.BuildClipAck(keys.ServerToClientKey, 7, 1);
        Assert.AreEqual(42, ack.Length);
        Assert.AreEqual("1107000000000000000103F90BAA8D08CFEC6CFAFF5DB1841A9D44617F41CB6FD788B7DF3CFA79C0C42E", Convert.ToHexString(ack));
        Assert.IsTrue(ClipBridgeCrypto.TryVerifyClipAck(keys.ServerToClientKey, ack, out var ackSequence, out var ackStatus));
        Assert.AreEqual(7UL, ackSequence);
        Assert.AreEqual((byte)1, ackStatus);
        ack[^1] ^= 1;
        Assert.IsFalse(ClipBridgeCrypto.TryVerifyClipAck(keys.ServerToClientKey, ack, out _, out _));

        Assert.ThrowsException<FormatException>(() => ClipBridgeCrypto.ParsePairingInput(new string('A', 27)));
        Assert.ThrowsException<FormatException>(() => ClipBridgeCrypto.ParsePairingInput(new string('A', 25) + "B"));
        var encodedPsk = ClipBridgeCrypto.EncodeBase32(psk);
        var lastSymbol = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".IndexOf(encodedPsk[^1]);
        var invalidTail = encodedPsk[..^1] + "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[lastSymbol | 1];
        Assert.ThrowsException<FormatException>(() => ClipBridgeCrypto.ParsePairingInput(invalidTail));
    }

    private static SessionProcessResult SendSingleMessage(SecureSessionManager server, string deviceId, byte[] message, int maxChunkBytes)
    {
        var chunks = ChunkCodec.Split(1, message, maxChunkBytes);
        SessionProcessResult? last = null;
        foreach (var chunk in chunks)
        {
            last = server.ProcessIncomingChunk(deviceId, chunk);
            if (!last.Accepted) return last;
        }
        return last!;
    }
}
