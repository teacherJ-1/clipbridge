using System.Security.Cryptography;
using System.Text;

namespace ClipBridge.Protocol;

internal enum HandshakePhase
{
    Idle,
    AwaitingClientFinish,
    Authenticated
}

internal sealed class RateLimitState
{
    public int FailedAttempts { get; set; }
    public DateTimeOffset FirstFailureUtc { get; set; } = DateTimeOffset.MinValue;
    public DateTimeOffset LockedUntilUtc { get; set; } = DateTimeOffset.MinValue;
    public DateTimeOffset LastTouchedUtc { get; set; } = DateTimeOffset.MinValue;
}

internal sealed class DeviceState
{
    public ChunkReassembler Reassembler { get; } = new();
    public HandshakePhase Phase { get; set; } = HandshakePhase.Idle;
    public SessionKeys? Keys { get; set; }
    public byte[]? ExpectedClientTag { get; set; }
    public ulong LastAcceptedSequence { get; set; }
    public DateTimeOffset LastActivityUtc { get; set; } = DateTimeOffset.MinValue;
    public DateTimeOffset LastTouchedUtc { get; set; } = DateTimeOffset.MinValue;

    public void ResetSession()
    {
        Phase = HandshakePhase.Idle;
        if (Keys is not null)
        {
            CryptographicOperations.ZeroMemory(Keys.ServerAuthKey);
            CryptographicOperations.ZeroMemory(Keys.ClientAuthKey);
            CryptographicOperations.ZeroMemory(Keys.ClientToServerKey);
            CryptographicOperations.ZeroMemory(Keys.ServerToClientKey);
            Keys = null;
        }
        if (ExpectedClientTag is not null)
        {
            CryptographicOperations.ZeroMemory(ExpectedClientTag);
            ExpectedClientTag = null;
        }
        LastAcceptedSequence = 0;
        Reassembler.Reset();
    }
}
