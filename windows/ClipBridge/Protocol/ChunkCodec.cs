using ClipBridge.Localization;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace ClipBridge.Protocol;

public static class ChunkCodec
{
    public const int HeaderSize = 6;
    public const int MinimumPayloadSize = 14;
    public const int MaximumPayloadSize = 506;
    public const int MaximumMessageBytes = ClipBridgeCrypto.MaximumClipboardBytes + 64;
    public const int MaximumChunkCount = 5000;

    public static List<byte[]> Split(ushort messageId, ReadOnlySpan<byte> payload, int maxChunkBytes)
    {
        if (payload.IsEmpty)
        {
            throw new ArgumentException(Strings.EmptyPayload, nameof(payload));
        }

        int payloadPerChunk = Math.Clamp(maxChunkBytes - HeaderSize, MinimumPayloadSize, MaximumPayloadSize);
        int totalChunks = (payload.Length + payloadPerChunk - 1) / payloadPerChunk;
        if (totalChunks > MaximumChunkCount)
        {
            throw new InvalidOperationException(Strings.ChunkLimit);
        }

        var chunks = new List<byte[]>(totalChunks);
        for (int i = 0; i < totalChunks; i++)
        {
            int offset = i * payloadPerChunk;
            int length = Math.Min(payloadPerChunk, payload.Length - offset);
            var chunk = new byte[HeaderSize + length];
            BinaryPrimitives.WriteUInt16LittleEndian(chunk.AsSpan(0, 2), messageId);
            BinaryPrimitives.WriteUInt16LittleEndian(chunk.AsSpan(2, 2), (ushort)i);
            BinaryPrimitives.WriteUInt16LittleEndian(chunk.AsSpan(4, 2), (ushort)totalChunks);
            payload.Slice(offset, length).CopyTo(chunk.AsSpan(HeaderSize));
            chunks.Add(chunk);
        }
        return chunks;
    }
}

public sealed class ChunkReassembler
{
    private readonly MemoryStream buffer = new();
    private ushort currentMessageId;
    private ushort expectedChunkIndex;
    private ushort expectedChunkCount;
    private DateTimeOffset lastActivityUtc = DateTimeOffset.MinValue;

    public bool TryAppend(ReadOnlySpan<byte> chunk, DateTimeOffset nowUtc, out byte[]? completedMessage, out string? error)
    {
        completedMessage = null;
        error = null;

        if (chunk.Length < ChunkCodec.HeaderSize + 1)
        {
            Reset();
            error = Strings.ShortChunk;
            return false;
        }

        ushort messageId = BinaryPrimitives.ReadUInt16LittleEndian(chunk.Slice(0, 2));
        ushort chunkIndex = BinaryPrimitives.ReadUInt16LittleEndian(chunk.Slice(2, 2));
        ushort chunkCount = BinaryPrimitives.ReadUInt16LittleEndian(chunk.Slice(4, 2));

        if (chunkCount == 0 || chunkIndex >= chunkCount || chunkCount > ChunkCodec.MaximumChunkCount)
        {
            Reset();
            error = Strings.BadIndex;
            return false;
        }

        if (buffer.Length > 0 && nowUtc - lastActivityUtc > TimeSpan.FromSeconds(20))
        {
            Reset();
        }

        if (chunkIndex == 0)
        {
            Reset();
            currentMessageId = messageId;
            expectedChunkCount = chunkCount;
        }

        if (messageId != currentMessageId || chunkCount != expectedChunkCount || chunkIndex != expectedChunkIndex)
        {
            Reset();
            error = Strings.ChunkOrder;
            return false;
        }

        var payload = chunk.Slice(ChunkCodec.HeaderSize);
        if (buffer.Length + payload.Length > ChunkCodec.MaximumMessageBytes)
        {
            Reset();
            error = Strings.MessageLimit;
            return false;
        }

        buffer.Write(payload);
        lastActivityUtc = nowUtc;
        expectedChunkIndex++;

        if (expectedChunkIndex == expectedChunkCount)
        {
            completedMessage = buffer.ToArray();
            Reset();
        }

        return true;
    }

    public void Reset()
    {
        if (buffer.TryGetBuffer(out var segment) && segment.Count > 0)
        {
            CryptographicOperations.ZeroMemory(segment);
        }
        buffer.SetLength(0);
        currentMessageId = 0;
        expectedChunkIndex = 0;
        expectedChunkCount = 0;
        lastActivityUtc = DateTimeOffset.MinValue;
    }
}
