using ClipBridge.Localization;
using System.Security.Cryptography;
using System.Text;
namespace ClipBridge.Protocol;
public sealed record SessionProcessResult(
    bool Accepted,
    byte[]? ResponseMessage = null,
    string? ReceivedText = null,
    ulong ReceivedSequence = 0,
    string? SecurityAlert = null,
    bool IsLockedOut = false);
public sealed class SecureSessionManager : IDisposable
{
    public const int MaxTrackedDevices = 32;
    public const int MaxLockoutEntries = 128;
    private const int MaxFailedAttemptsBeforeLockout = 5;
    private static readonly TimeSpan FailureWindow = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan SessionIdleTimeout = TimeSpan.FromMinutes(15);
    private readonly object syncRoot = new();
    private readonly Dictionary<string, DeviceState> devices = new(StringComparer.Ordinal);
    private readonly Dictionary<string, RateLimitState> lockoutTable = new(StringComparer.Ordinal);
    private readonly Func<DateTimeOffset> clock;
    private byte[] psk;
    public SecureSessionManager(byte[] psk, Func<DateTimeOffset>? clock = null)
    {
        if (psk.Length != ClipBridgeCrypto.PskLength)
        {
            throw new ArgumentException(Strings.PskSize(ClipBridgeCrypto.PskLength), nameof(psk));
        }
        this.psk = (byte[])psk.Clone();
        this.clock = clock ?? (() => DateTimeOffset.UtcNow);
    }
    public void UpdatePsk(byte[] newPsk)
    {
        if (newPsk.Length != ClipBridgeCrypto.PskLength)
        {
            throw new ArgumentException(Strings.PskSize(ClipBridgeCrypto.PskLength), nameof(newPsk));
        }
        lock (syncRoot)
        {
            CryptographicOperations.ZeroMemory(psk);
            psk = (byte[])newPsk.Clone();
            foreach (var state in devices.Values) state.ResetSession();
            devices.Clear();
            lockoutTable.Clear();
        }
    }
    public void DisconnectDevice(string deviceId)
    {
        lock (syncRoot)
        {
            if (devices.TryGetValue(deviceId, out var state))
            {
                state.ResetSession();
                devices.Remove(deviceId);
            }
        }
    }
    public int AuthenticatedSessionCount
    {
        get
        {
            lock (syncRoot)
            {
                var now = clock();
                int count = 0;
                foreach (var state in devices.Values)
                {
                    if (state.Phase == HandshakePhase.Authenticated && now - state.LastActivityUtc <= SessionIdleTimeout)
                    {
                        count++;
                    }
                }
                return count;
            }
        }
    }
    public SessionProcessResult ProcessIncomingChunk(string deviceId, ReadOnlySpan<byte> chunk)
    {
        lock (syncRoot)
        {
            var now = clock();
            if (lockoutTable.TryGetValue(deviceId, out var rateLimit) && rateLimit.LockedUntilUtc > now)
            {
                rateLimit.LastTouchedUtc = now;
                return new SessionProcessResult(
                    Accepted: false,
                    SecurityAlert: Strings.DeviceBlocked(ShortDeviceId(deviceId)),
                    IsLockedOut: true);
            }
            if (!devices.TryGetValue(deviceId, out var state))
            {
                PruneStaleDevices(now);
                if (devices.Count >= MaxTrackedDevices)
                {
                    // Authenticated sessions require the offline PSK and are never evicted by unauthenticated traffic.
                    var evictable = devices.Where(pair => pair.Value.Phase != HandshakePhase.Authenticated)
                        .OrderBy(pair => pair.Value.Phase == HandshakePhase.Idle ? 0 : 1)
                        .ThenBy(pair => pair.Value.LastTouchedUtc)
                        .FirstOrDefault();
                    if (evictable.Value is null)
                    {
                        return new SessionProcessResult(false, SecurityAlert: Strings.DeviceCapacity, IsLockedOut: true);
                    }
                    evictable.Value.ResetSession();
                    devices.Remove(evictable.Key);
                }
                state = new DeviceState();
                devices[deviceId] = state;
            }
            state.LastTouchedUtc = now;
            if (!state.Reassembler.TryAppend(chunk, now, out var message, out var chunkError))
            {
                var locked = RecordFailure(deviceId, state, now);
                return new SessionProcessResult(
                    Accepted: false,
                    SecurityAlert: locked
                        ? Strings.ChunkLockout(ShortDeviceId(deviceId), chunkError)
                        : Strings.RejectedChunk(ShortDeviceId(deviceId), chunkError),
                    IsLockedOut: locked);
            }
            if (message is null)
            {
                // Valid partial chunk; wait for remaining chunks
                state.LastActivityUtc = now;
                return new SessionProcessResult(Accepted: true);
            }
            return ProcessCompleteMessage(deviceId, state, message, now);
        }
    }
    private SessionProcessResult ProcessCompleteMessage(string deviceId, DeviceState state, byte[] message, DateTimeOffset now)
    {
        if (message.Length < 2)
        {
            var locked = RecordFailure(deviceId, state, now);
            return new SessionProcessResult(
                Accepted: false,
                SecurityAlert: Strings.EmptyMessage(ShortDeviceId(deviceId)),
                IsLockedOut: locked);
        }
        var messageType = (MessageType)message[0];
        return messageType switch
        {
            MessageType.ClientHello => HandleClientHello(deviceId, state, message, now),
            MessageType.ClientFinish => HandleClientFinish(deviceId, state, message, now),
            MessageType.ClipPayload => HandleClipPayload(deviceId, state, message, now),
            _ => HandleUnknownMessage(deviceId, state, messageType, now)
        };
    }
    private SessionProcessResult HandleClientHello(string deviceId, DeviceState state, byte[] message, DateTimeOffset now)
    {
        const int expectedLength = 1 + 1 + ClipBridgeCrypto.NonceLength + ClipBridgeCrypto.UncompressedP256PublicKeyLength;
        if (message.Length != expectedLength || message[1] != ClipBridgeCrypto.ProtocolVersion)
        {
            var locked = RecordFailure(deviceId, state, now);
            return new SessionProcessResult(
                Accepted: false,
                SecurityAlert: Strings.BadHandshake(ShortDeviceId(deviceId)),
                IsLockedOut: locked);
        }
        var clientNonce = message.AsSpan(2, ClipBridgeCrypto.NonceLength);
        var clientPub = message.AsSpan(2 + ClipBridgeCrypto.NonceLength, ClipBridgeCrypto.UncompressedP256PublicKeyLength);
        try
        {
            var (serverEcdh, serverPub) = ClipBridgeCrypto.CreateEphemeralP256();
            byte[] sharedSecret;
            using (serverEcdh)
            {
                sharedSecret = ClipBridgeCrypto.DeriveP256SharedSecret(serverEcdh, clientPub);
            }
            var serverNonce = new byte[ClipBridgeCrypto.NonceLength];
            RandomNumberGenerator.Fill(serverNonce);
            var transcript = ClipBridgeCrypto.BuildHandshakeTranscript(clientNonce, clientPub, serverNonce, serverPub);
            var keys = ClipBridgeCrypto.DeriveSessionKeys(sharedSecret, psk, clientNonce, serverNonce);
            CryptographicOperations.ZeroMemory(sharedSecret);
            var serverTag = ClipBridgeCrypto.ComputeServerAuthTag(keys.ServerAuthKey, transcript);
            var expectedClientTag = ClipBridgeCrypto.ComputeClientAuthTag(keys.ClientAuthKey, transcript, serverTag);
            state.ResetSession();
            state.Phase = HandshakePhase.AwaitingClientFinish;
            state.Keys = keys;
            state.ExpectedClientTag = expectedClientTag;
            state.LastActivityUtc = now;
            var serverHello = new byte[1 + 1 + ClipBridgeCrypto.NonceLength + ClipBridgeCrypto.UncompressedP256PublicKeyLength + ClipBridgeCrypto.HmacTagLength];
            int offset = 0;
            serverHello[offset++] = (byte)MessageType.ServerHello;
            serverHello[offset++] = ClipBridgeCrypto.ProtocolVersion;
            serverNonce.CopyTo(serverHello.AsSpan(offset));
            offset += ClipBridgeCrypto.NonceLength;
            serverPub.CopyTo(serverHello.AsSpan(offset));
            offset += ClipBridgeCrypto.UncompressedP256PublicKeyLength;
            serverTag.CopyTo(serverHello.AsSpan(offset));
            return new SessionProcessResult(Accepted: true, ResponseMessage: serverHello);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException { InnerException: CryptographicException } or ArgumentException)
        {
            state.ResetSession();
            var locked = RecordFailure(deviceId, state, now);
            return new SessionProcessResult(
                Accepted: false,
                SecurityAlert: Strings.BadPoint(ShortDeviceId(deviceId)),
                IsLockedOut: locked);
        }
    }
    private SessionProcessResult HandleClientFinish(string deviceId, DeviceState state, byte[] message, DateTimeOffset now)
    {
        const int expectedLength = 1 + ClipBridgeCrypto.HmacTagLength;
        if (state.Phase != HandshakePhase.AwaitingClientFinish ||
            state.ExpectedClientTag is null ||
            message.Length != expectedLength ||
            now - state.LastActivityUtc > HandshakeTimeout)
        {
            state.ResetSession();
            var locked = RecordFailure(deviceId, state, now);
            return new SessionProcessResult(
                Accepted: false,
                SecurityAlert: Strings.BadFinish(ShortDeviceId(deviceId)),
                IsLockedOut: locked);
        }
        var clientTag = message.AsSpan(1, ClipBridgeCrypto.HmacTagLength);
        if (!ClipBridgeCrypto.FixedTimeEquals(clientTag, state.ExpectedClientTag))
        {
            state.ResetSession();
            var locked = RecordFailure(deviceId, state, now);
            return new SessionProcessResult(
                Accepted: false,
                SecurityAlert: locked
                    ? Strings.AuthLockout(ShortDeviceId(deviceId))
                    : Strings.BadPairingKey(ShortDeviceId(deviceId)),
                IsLockedOut: locked);
        }
        state.Phase = HandshakePhase.Authenticated;
        CryptographicOperations.ZeroMemory(state.ExpectedClientTag);
        state.ExpectedClientTag = null;
        state.LastAcceptedSequence = 0;
        state.LastActivityUtc = now;
        lockoutTable.Remove(deviceId);
        var ready = ClipBridgeCrypto.BuildSessionReady(state.Keys!.ServerToClientKey);
        return new SessionProcessResult(Accepted: true, ResponseMessage: ready);
    }
    private SessionProcessResult HandleClipPayload(string deviceId, DeviceState state, byte[] message, DateTimeOffset now)
    {
        if (state.Phase != HandshakePhase.Authenticated || state.Keys is null)
        {
            var locked = RecordFailure(deviceId, state, now);
            return new SessionProcessResult(
                Accepted: false,
                SecurityAlert: Strings.UnauthorizedWrite(ShortDeviceId(deviceId)),
                IsLockedOut: locked);
        }
        if (now - state.LastActivityUtc > SessionIdleTimeout)
        {
            state.ResetSession();
            return new SessionProcessResult(
                Accepted: false,
                SecurityAlert: Strings.ExpiredSession(ShortDeviceId(deviceId)));
        }
        try
        {
            var (sequence, payloadType, plaintext) = ClipBridgeCrypto.DecryptClipPayload(state.Keys.ClientToServerKey, message);
            if (sequence == 0 || sequence <= state.LastAcceptedSequence)
            {
                var locked = RecordFailure(deviceId, state, now);
                return new SessionProcessResult(
                    Accepted: false,
                    SecurityAlert: Strings.ReplayBlocked(ShortDeviceId(deviceId), sequence, state.LastAcceptedSequence),
                    IsLockedOut: locked);
            }
            if (payloadType != ClipboardPayloadType.Utf8Text)
            {
                return new SessionProcessResult(
                    Accepted: false,
                    SecurityAlert: Strings.UnsupportedPayload(payloadType));
            }
            var text = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(plaintext);
            state.LastAcceptedSequence = sequence;
            state.LastActivityUtc = now;
            return new SessionProcessResult(
                Accepted: true,
                ReceivedText: text,
                ReceivedSequence: sequence);
        }
        catch (Exception ex) when (ex is CryptographicException or DecoderFallbackException)
        {
            var locked = RecordFailure(deviceId, state, now);
            return new SessionProcessResult(
                Accepted: false,
                SecurityAlert: Strings.BadCiphertext(ShortDeviceId(deviceId)),
                IsLockedOut: locked);
        }
    }
    private SessionProcessResult HandleUnknownMessage(string deviceId, DeviceState state, MessageType messageType, DateTimeOffset now)
    {
        var locked = RecordFailure(deviceId, state, now);
        return new SessionProcessResult(
            Accepted: false,
            SecurityAlert: Strings.UnknownMessage((byte)messageType, ShortDeviceId(deviceId)),
            IsLockedOut: locked);
    }
    private bool RecordFailure(string deviceId, DeviceState state, DateTimeOffset now)
    {
        if (!lockoutTable.TryGetValue(deviceId, out var entry))
        {
            PruneLockoutTable(now);
            if (lockoutTable.Count >= MaxLockoutEntries)
            {
                var oldest = lockoutTable
                    .OrderBy(pair => pair.Value.LockedUntilUtc <= now ? 0 : 1)
                    .ThenBy(pair => pair.Value.LastTouchedUtc)
                    .First();
                lockoutTable.Remove(oldest.Key);
            }
            entry = new RateLimitState();
            lockoutTable[deviceId] = entry;
        }
        entry.LastTouchedUtc = now;
        if (now - entry.FirstFailureUtc > FailureWindow)
        {
            entry.FailedAttempts = 0;
            entry.FirstFailureUtc = now;
        }
        if (entry.FailedAttempts == 0) entry.FirstFailureUtc = now;
        entry.FailedAttempts++;
        if (entry.FailedAttempts >= MaxFailedAttemptsBeforeLockout)
        {
            entry.LockedUntilUtc = now + LockoutDuration;
            entry.FailedAttempts = 0;
            state.ResetSession();
            // Free the active session slot so spoofed attackers cannot exhaust capacity via lockouts.
            devices.Remove(deviceId);
            return true;
        }
        return false;
    }
    private void PruneStaleDevices(DateTimeOffset now)
    {
        var toRemove = new List<string>();
        foreach (var kv in devices)
        {
            bool expired = kv.Value.Phase switch
            {
                HandshakePhase.Authenticated => now - kv.Value.LastActivityUtc > SessionIdleTimeout,
                HandshakePhase.AwaitingClientFinish => now - kv.Value.LastActivityUtc > HandshakeTimeout,
                _ => now - kv.Value.LastTouchedUtc > SessionIdleTimeout
            };
            if (expired)
            {
                toRemove.Add(kv.Key);
            }
        }
        foreach (var key in toRemove)
        {
            devices[key].ResetSession();
            devices.Remove(key);
        }
        PruneLockoutTable(now);
    }
    private void PruneLockoutTable(DateTimeOffset now)
    {
        var toRemove = new List<string>();
        foreach (var kv in lockoutTable)
        {
            bool noRecentFailures = kv.Value.FailedAttempts == 0 || now - kv.Value.FirstFailureUtc > FailureWindow;
            if (kv.Value.LockedUntilUtc <= now && noRecentFailures)
            {
                toRemove.Add(kv.Key);
            }
        }
        foreach (var key in toRemove)
        {
            lockoutTable.Remove(key);
        }
    }
    public byte[]? BuildAuthenticatedClipAck(string deviceId, ulong sequence, byte status)
    {
        lock (syncRoot)
        {
            if (!devices.TryGetValue(deviceId, out var state) || state.Phase != HandshakePhase.Authenticated || state.Keys is null)
            {
                return null;
            }
            state.LastTouchedUtc = clock();
            return ClipBridgeCrypto.BuildClipAck(state.Keys.ServerToClientKey, sequence, status);
        }
    }
    public void DisconnectAllDevices()
    {
        lock (syncRoot)
        {
            foreach (var state in devices.Values) state.ResetSession();
            devices.Clear();
        }
    }
    public void Dispose()
    {
        lock (syncRoot)
        {
            DisconnectAllDevices();
            lockoutTable.Clear();
            CryptographicOperations.ZeroMemory(psk);
            psk = Array.Empty<byte>();
        }
    }
    private static string ShortDeviceId(string deviceId)
    {
        if (string.IsNullOrEmpty(deviceId))
        {
            return "unknown";
        }
        return deviceId.Length <= 12 ? deviceId : deviceId[^12..];
    }
}
