using ClipBridge.Protocol;
using ClipBridge.Storage;
using ClipBridge.UI;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace ClipBridge.Tests;

public sealed partial class SecurityProtocolTests
{
    [TestMethod]
    public void ConfigStore_DpapiEncryption_RoundTrip()
    {
        var tempDir = Path.Combine(AppContext.BaseDirectory, "dpapi_test_" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new ConfigStore(tempDir);
            var (psk1, settings1, newlyCreated) = store.LoadOrCreate();
            Assert.IsTrue(newlyCreated);

            var path = Path.Combine(tempDir, "config.json");
            var original = File.ReadAllBytes(path);
            settings1.StealthAutoPause = true;
            // Deny replacement. The original must survive and staging files must be cleaned up.
            using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                try
                {
                    store.Save(psk1, settings1);
                    Assert.Fail("Replacing a locked file should fail.");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
            CollectionAssert.AreEqual(original, File.ReadAllBytes(path));
            Assert.AreEqual(0, Directory.GetFiles(tempDir, "*.tmp").Length);
            store.Save(psk1, settings1);

            var (psk2, settings2, newlyCreated2) = store.LoadOrCreate();
            Assert.IsFalse(newlyCreated2);
            CollectionAssert.AreEqual(psk1, psk2);
            Assert.IsTrue(settings2.StealthAutoPause);
            Assert.AreEqual(0, Directory.GetFiles(tempDir, "*.tmp").Length);

            const string broken = "{invalid";
            File.WriteAllText(path, broken);
            var recovered = store.LoadOrCreate();
            Assert.IsTrue(recovered.NewlyGenerated);
            Assert.AreEqual(broken, File.ReadAllText(path + ".bak"));
            var reopened = store.LoadOrCreate();
            Assert.IsFalse(reopened.NewlyGenerated);
            CollectionAssert.AreEqual(recovered.Psk, reopened.Psk);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [TestMethod]
    public void DeviceLimit_EvictsLeastRecentlyTouchedPartialMessage()
    {
        var now = DateTimeOffset.UtcNow;
        using var server = new SecureSessionManager(ClipBridgeCrypto.GeneratePsk(), () => now);
        Assert.AreEqual(32, SecureSessionManager.MaxTrackedDevices);
        var (key, pub) = ClipBridgeCrypto.CreateEphemeralP256();
        using var ephemeral = key;
        var chunks = ChunkCodec.Split(1, BuildClientHello(new byte[16], pub), 40);
        Assert.AreEqual(3, chunks.Count);
        bool Send(int id, int index)
        {
            now = now.AddMilliseconds(1);
            return server.ProcessIncomingChunk($"phone-{id}", chunks[index]).Accepted;
        }
        for (int i = 0; i < 32; i++) Assert.IsTrue(Send(i, 0));
        Assert.IsTrue(Send(0, 1));
        Assert.IsTrue(Send(32, 0));
        Assert.IsTrue(Send(0, 2));
        for (int i = 2; i <= 32; i++) Assert.IsTrue(Send(i, 1));
        Assert.IsFalse(Send(1, 1));
    }

    [TestMethod]
    public void Handshake_ExpiresAfterThirtySeconds()
    {
        var now = DateTimeOffset.UtcNow;
        var psk = ClipBridgeCrypto.GeneratePsk();
        using var server = new SecureSessionManager(psk, () => now);
        PerformClientHandshake(server, "late", psk, 180, () => now = now.AddSeconds(31), true);
        Assert.AreEqual(0, server.AuthenticatedSessionCount);
        PerformClientHandshake(server, "on-time", psk, 180, () => now = now.AddSeconds(30));
        Assert.AreEqual(1, server.AuthenticatedSessionCount);
    }

    [TestMethod]
    public void IdleSession_ExpiresAfterFifteenMinutes()
    {
        var now = DateTimeOffset.UtcNow;
        var psk = ClipBridgeCrypto.GeneratePsk();
        using var server = new SecureSessionManager(psk, () => now);
        var keys = PerformClientHandshake(server, "phone", psk, 180);
        now = now.AddMinutes(15);
        Assert.AreEqual(1, server.AuthenticatedSessionCount);
        now = now.AddSeconds(1);
        Assert.AreEqual(0, server.AuthenticatedSessionCount);
        var frame = ClipBridgeCrypto.EncryptClipPayload(keys.ClientToServerKey, 1, ClipboardPayloadType.Utf8Text, "text"u8);
        Assert.IsFalse(SendSingleMessage(server, "phone", frame, 180).Accepted);
    }

    [TestMethod]
    public void DisconnectAll_RemovesBothSessions()
    {
        var psk = ClipBridgeCrypto.GeneratePsk();
        using var server = new SecureSessionManager(psk);
        foreach (var id in new[] { "one", "two" }) PerformClientHandshake(server, id, psk, 180);
        Assert.AreEqual(2, server.AuthenticatedSessionCount);
        server.DisconnectAllDevices();
        Assert.AreEqual(0, server.AuthenticatedSessionCount);
        foreach (var id in new[] { "one", "two" }) Assert.IsNull(server.BuildAuthenticatedClipAck(id, 1, 0));
    }

    [TestMethod]
    public void ClientHello_RejectsOffCurveOrigin()
    {
        using var server = new SecureSessionManager(ClipBridgeCrypto.GeneratePsk());
        var point = new byte[65];
        point[0] = 4;
        var result = SendSingleMessage(server, "phone", BuildClientHello(new byte[16], point), 180);
        Assert.IsFalse(result.Accepted);
        Assert.IsNull(result.ResponseMessage);
        Assert.AreEqual(0, server.AuthenticatedSessionCount);
    }

    [TestMethod]
    public void Reassembly_RejectsLateAndOutOfOrderChunks()
    {
        var now = DateTimeOffset.UtcNow;
        var chunks = ChunkCodec.Split(1, new byte[40], 20);
        var receiver = new ChunkReassembler();
        Assert.IsTrue(receiver.TryAppend(chunks[0], now, out _, out _));
        Assert.IsFalse(receiver.TryAppend(chunks[2], now, out _, out _));
        Assert.IsTrue(receiver.TryAppend(chunks[0], now, out _, out _));
        Assert.IsTrue(receiver.TryAppend(chunks[1], now.AddSeconds(20), out _, out _));
        Assert.IsFalse(receiver.TryAppend(chunks[2], now.AddSeconds(41), out var result, out _));
        Assert.IsNull(result);
    }

    [TestMethod]
    public void Reassembly_RejectsOversizedMessage()
    {
        var receiver = new ChunkReassembler();
        var now = DateTimeOffset.UtcNow;
        var chunks = ChunkCodec.Split(1, new byte[ChunkCodec.MaximumMessageBytes + 1], 512);
        foreach (var chunk in chunks.SkipLast(1))
            Assert.IsTrue(receiver.TryAppend(chunk, now, out _, out _));
        Assert.IsFalse(receiver.TryAppend(chunks[^1], now, out var result, out var error));
        Assert.IsNull(result);
        Assert.IsNotNull(error);
    }

    [TestMethod]
    public void QrRuleThree_AddsFortyForFinderLikeRowOrColumn()
    {
        // A checkerboard avoids runs, solid blocks and dark-module imbalance.
        var matrix = new bool[11, 11];
        for (int i = 0; i < 11; i++)
            for (int j = 0; j < 11; j++) matrix[i, j] = (i + j) % 2 == 0;
        Assert.AreEqual(0, QrPenalty.ComputePenalty(11, matrix));
        const string pattern = "10111010000";
        for (int i = 0; i < 11; i++) matrix[4, i] = pattern[i] == '1';
        Assert.AreEqual(40, QrPenalty.ComputePenalty(11, matrix));
        for (int i = 0; i < 11; i++) matrix[4, i] = i % 2 == 0;
        for (int i = 0; i < 11; i++) matrix[i, 4] = pattern[i] == '1';
        Assert.AreEqual(40, QrPenalty.ComputePenalty(11, matrix));
    }
}
