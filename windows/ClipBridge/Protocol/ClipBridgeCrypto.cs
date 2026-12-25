using ClipBridge.Localization;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace ClipBridge.Protocol;

public sealed record DerivedBleProfile(
    Guid ServiceId,
    Guid WriteCharacteristicId,
    Guid NotifyCharacteristicId,
    string KeyFingerprint);

public sealed record SessionKeys(
    byte[] ServerAuthKey,
    byte[] ClientAuthKey,
    byte[] ClientToServerKey,
    byte[] ServerToClientKey);

public enum MessageType : byte
{
    ClientHello = 0x01,
    ServerHello = 0x02,
    ClientFinish = 0x03,
    SessionReady = 0x04,
    ClipPayload = 0x10,
    ClipAck = 0x11,
}

public enum ClipboardPayloadType : byte
{
    Utf8Text = 0x01
}

public static class ClipBridgeCrypto
{
    public const byte ProtocolVersion = 0x02;
    public const int PskLength = 16; // 128-bit pairing secret (26 Base32 chars)
    public const int NonceLength = 16;
    public const int UncompressedP256PublicKeyLength = 65;
    public const int HmacTagLength = 32;
    public const int AesGcmTagLength = 16;
    public const int AesGcmNonceLength = 12;
    public const int MaximumClipboardBytes = 64 * 1024; // 64 KiB UTF-8

    private static readonly byte[] HkdfSalt = Encoding.ASCII.GetBytes("ClipBridge-v2-Salt");
    private static readonly byte[] HandshakeDomain = Encoding.ASCII.GetBytes("CB2-HANDSHAKE");

    public static byte[] GeneratePsk()
    {
        var psk = new byte[PskLength];
        RandomNumberGenerator.Fill(psk);
        return psk;
    }

    public static string EncodeBase32(ReadOnlySpan<byte> data) => PairingCodeCodec.EncodeBase32(data);
    public static byte[] DecodeBase32(string input) => PairingCodeCodec.DecodeBase32(input);
    public static string FormatPairingCode(ReadOnlySpan<byte> psk) => PairingCodeCodec.FormatPairingCode(psk);
    public static string FormatPairingUri(ReadOnlySpan<byte> psk) => PairingCodeCodec.FormatPairingUri(psk);
    public static byte[] ParsePairingInput(string input) => PairingCodeCodec.ParsePairingInput(input);

    public static DerivedBleProfile DeriveBleProfile(ReadOnlySpan<byte> psk)
    {
        ValidatePsk(psk);
        var serviceId = DeriveRfc4122Uuid(psk, "cb2-ble-service-uuid");
        var writeId = DeriveRfc4122Uuid(psk, "cb2-ble-write-uuid");
        var notifyId = DeriveRfc4122Uuid(psk, "cb2-ble-notify-uuid");
        var fpBytes = DeriveKey(psk, HkdfSalt, "cb2-key-fingerprint", 4);
        var fpHex = Convert.ToHexString(fpBytes);
        var fingerprint = $"K-{fpHex[..4]}-{fpHex[4..]}";
        return new DerivedBleProfile(serviceId, writeId, notifyId, fingerprint);
    }

    public static Guid DeriveRfc4122Uuid(ReadOnlySpan<byte> psk, string info)
    {
        var bytes = DeriveKey(psk, HkdfSalt, info, 16);
        bytes[6] = (byte)((bytes[6] & 0x0F) | 0x40); // Version 4
        bytes[8] = (byte)((bytes[8] & 0x3F) | 0x80); // RFC 4122 variant
        // Always format big-endian canonical UUID string to match Apple CBUUID byte-for-byte
        var hex = Convert.ToHexString(bytes);
        var uuidString = $"{hex[..8]}-{hex[8..12]}-{hex[12..16]}-{hex[16..20]}-{hex[20..32]}";
        return Guid.Parse(uuidString);
    }

    public static (ECDiffieHellman KeyPair, byte[] PublicKeyUncompressed) CreateEphemeralP256()
    {
        var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var pub = ExportUncompressedP256PublicKey(ecdh);
        return (ecdh, pub);
    }

    public static byte[] ExportUncompressedP256PublicKey(ECDiffieHellman ecdh)
    {
        var parameters = ecdh.ExportParameters(false);
        if (parameters.Q.X is null || parameters.Q.Y is null)
        {
            throw new CryptographicException(Strings.KeyExportFailed);
        }

        var result = new byte[UncompressedP256PublicKeyLength];
        result[0] = 0x04;
        CopyCoordinateLeftPadded(parameters.Q.X, result.AsSpan(1, 32));
        CopyCoordinateLeftPadded(parameters.Q.Y, result.AsSpan(33, 32));
        return result;
    }

    public static byte[] DeriveP256SharedSecret(ECDiffieHellman localPrivateKey, ReadOnlySpan<byte> peerUncompressedPublicKey)
    {
        if (peerUncompressedPublicKey.Length != UncompressedP256PublicKeyLength || peerUncompressedPublicKey[0] != 0x04)
        {
            throw new CryptographicException(Strings.BadPeerKey);
        }

        var peerParams = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = peerUncompressedPublicKey.Slice(1, 32).ToArray(),
                Y = peerUncompressedPublicKey.Slice(33, 32).ToArray()
            }
        };

        using var peerEcdh = ECDiffieHellman.Create(peerParams);
        return localPrivateKey.DeriveRawSecretAgreement(peerEcdh.PublicKey);
    }

    public static byte[] BuildHandshakeTranscript(
        ReadOnlySpan<byte> clientNonce,
        ReadOnlySpan<byte> clientPub,
        ReadOnlySpan<byte> serverNonce,
        ReadOnlySpan<byte> serverPub)
    {
        var transcript = new byte[HandshakeDomain.Length + 1 + NonceLength + UncompressedP256PublicKeyLength + NonceLength + UncompressedP256PublicKeyLength];
        int offset = 0;
        HandshakeDomain.CopyTo(transcript.AsSpan(offset));
        offset += HandshakeDomain.Length;
        transcript[offset++] = ProtocolVersion;
        clientNonce.CopyTo(transcript.AsSpan(offset));
        offset += NonceLength;
        clientPub.CopyTo(transcript.AsSpan(offset));
        offset += UncompressedP256PublicKeyLength;
        serverNonce.CopyTo(transcript.AsSpan(offset));
        offset += NonceLength;
        serverPub.CopyTo(transcript.AsSpan(offset));
        return transcript;
    }

    public static SessionKeys DeriveSessionKeys(
        ReadOnlySpan<byte> ecdhSharedSecret,
        ReadOnlySpan<byte> psk,
        ReadOnlySpan<byte> clientNonce,
        ReadOnlySpan<byte> serverNonce)
    {
        ValidatePsk(psk);
        var ikm = new byte[ecdhSharedSecret.Length + psk.Length];
        ecdhSharedSecret.CopyTo(ikm);
        psk.CopyTo(ikm.AsSpan(ecdhSharedSecret.Length));

        var salt = new byte[clientNonce.Length + serverNonce.Length];
        clientNonce.CopyTo(salt);
        serverNonce.CopyTo(salt.AsSpan(clientNonce.Length));

        try
        {
            var serverAuthKey = DeriveKey(ikm, salt, "cb2-server-auth", 32);
            var clientAuthKey = DeriveKey(ikm, salt, "cb2-client-auth", 32);
            var c2sKey = DeriveKey(ikm, salt, "cb2-c2s-aes256", 32);
            var s2cKey = DeriveKey(ikm, salt, "cb2-s2c-aes256", 32);
            return new SessionKeys(serverAuthKey, clientAuthKey, c2sKey, s2cKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ikm);
        }
    }

    public static byte[] ComputeServerAuthTag(ReadOnlySpan<byte> serverAuthKey, ReadOnlySpan<byte> transcript)
        => HMACSHA256.HashData(serverAuthKey, transcript);

    public static byte[] ComputeClientAuthTag(ReadOnlySpan<byte> clientAuthKey, ReadOnlySpan<byte> transcript, ReadOnlySpan<byte> serverTag)
    {
        var input = new byte[transcript.Length + serverTag.Length];
        transcript.CopyTo(input);
        serverTag.CopyTo(input.AsSpan(transcript.Length));
        return HMACSHA256.HashData(clientAuthKey, input);
    }

    public static bool FixedTimeEquals(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
        => CryptographicOperations.FixedTimeEquals(a, b);

    public static byte[] EncryptClipPayload(
        ReadOnlySpan<byte> aesKey,
        ulong sequence,
        ClipboardPayloadType payloadType,
        ReadOnlySpan<byte> plaintext)
    {
        if (plaintext.Length > MaximumClipboardBytes)
        {
            throw new InvalidOperationException(Strings.ClipboardLimit(MaximumClipboardBytes / 1024));
        }

        Span<byte> nonce = stackalloc byte[AesGcmNonceLength];
        BuildAesGcmNonce(sequence, nonce);

        Span<byte> aad = stackalloc byte[10];
        BuildClipAad(sequence, payloadType, aad);

        var frame = new byte[1 + 8 + 1 + plaintext.Length + AesGcmTagLength];
        aad.CopyTo(frame.AsSpan(0, 10));

        var ciphertextSpan = frame.AsSpan(10, plaintext.Length);
        var tagSpan = frame.AsSpan(10 + plaintext.Length, AesGcmTagLength);

        using var aes = new AesGcm(aesKey, AesGcmTagLength);
        aes.Encrypt(nonce, plaintext, ciphertextSpan, tagSpan, aad);
        return frame;
    }

    public static (ulong Sequence, ClipboardPayloadType PayloadType, byte[] Plaintext) DecryptClipPayload(
        ReadOnlySpan<byte> aesKey,
        ReadOnlySpan<byte> frame)
    {
        if (frame.Length < 10 + AesGcmTagLength)
        {
            throw new CryptographicException(Strings.ShortFrame);
        }

        if (frame[0] != (byte)MessageType.ClipPayload)
        {
            throw new CryptographicException(Strings.WrongMessageType);
        }

        var sequence = BinaryPrimitives.ReadUInt64LittleEndian(frame.Slice(1, 8));
        var payloadType = (ClipboardPayloadType)frame[9];
        var ciphertextLength = frame.Length - 10 - AesGcmTagLength;
        if (ciphertextLength > MaximumClipboardBytes)
        {
            throw new CryptographicException(Strings.CiphertextLimit);
        }

        Span<byte> nonce = stackalloc byte[AesGcmNonceLength];
        BuildAesGcmNonce(sequence, nonce);

        var aad = frame.Slice(0, 10);
        var ciphertext = frame.Slice(10, ciphertextLength);
        var tag = frame.Slice(10 + ciphertextLength, AesGcmTagLength);
        var plaintext = new byte[ciphertextLength];

        using var aes = new AesGcm(aesKey, AesGcmTagLength);
        aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
        return (sequence, payloadType, plaintext);
    }

    public static byte[] BuildSessionReady(ReadOnlySpan<byte> serverToClientKey, byte status = 0x00)
    {
        Span<byte> header = stackalloc byte[2];
        header[0] = (byte)MessageType.SessionReady;
        header[1] = status;
        var frame = new byte[2 + HmacTagLength];
        header.CopyTo(frame);
        HMACSHA256.HashData(serverToClientKey, header, frame.AsSpan(2));
        return frame;
    }

    public static bool VerifySessionReady(ReadOnlySpan<byte> serverToClientKey, ReadOnlySpan<byte> frame, out byte status)
    {
        status = 0;
        if (frame.Length != 2 + HmacTagLength || frame[0] != (byte)MessageType.SessionReady)
        {
            return false;
        }
        Span<byte> expected = stackalloc byte[HmacTagLength];
        HMACSHA256.HashData(serverToClientKey, frame[..2], expected);
        if (!CryptographicOperations.FixedTimeEquals(expected, frame[2..]))
        {
            return false;
        }
        status = frame[1];
        return true;
    }

    public static byte[] BuildClipAck(ReadOnlySpan<byte> serverToClientKey, ulong sequence, byte status)
    {
        var frame = new byte[10 + HmacTagLength];
        frame[0] = (byte)MessageType.ClipAck;
        BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(1, 8), sequence);
        frame[9] = status;
        HMACSHA256.HashData(serverToClientKey, frame.AsSpan(0, 10), frame.AsSpan(10));
        return frame;
    }

    public static bool TryVerifyClipAck(ReadOnlySpan<byte> serverToClientKey, ReadOnlySpan<byte> frame, out ulong sequence, out byte status)
    {
        sequence = 0;
        status = 0;
        if (frame.Length != 10 + HmacTagLength || frame[0] != (byte)MessageType.ClipAck)
        {
            return false;
        }
        Span<byte> expected = stackalloc byte[HmacTagLength];
        HMACSHA256.HashData(serverToClientKey, frame[..10], expected);
        if (!CryptographicOperations.FixedTimeEquals(expected, frame[10..]))
        {
            return false;
        }
        sequence = BinaryPrimitives.ReadUInt64LittleEndian(frame.Slice(1, 8));
        status = frame[9];
        return status is 0x00 or 0x01;
    }

    private static void BuildAesGcmNonce(ulong sequence, Span<byte> nonce12)
    {
        nonce12.Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(nonce12.Slice(4, 8), sequence);
    }

    private static void BuildClipAad(ulong sequence, ClipboardPayloadType payloadType, Span<byte> aad10)
    {
        aad10[0] = (byte)MessageType.ClipPayload;
        BinaryPrimitives.WriteUInt64LittleEndian(aad10.Slice(1, 8), sequence);
        aad10[9] = (byte)payloadType;
    }

    private static byte[] DeriveKey(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> salt, string info, int outputLength)
    {
        var infoBytes = Encoding.ASCII.GetBytes(info);
        var output = new byte[outputLength];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, output, salt, infoBytes);
        return output;
    }

    private static void CopyCoordinateLeftPadded(byte[] coordinate, Span<byte> target32)
    {
        if (coordinate.Length > 32)
        {
            throw new CryptographicException(Strings.CoordinateLength);
        }
        target32.Clear();
        coordinate.CopyTo(target32.Slice(32 - coordinate.Length));
    }

    internal static void ValidatePsk(ReadOnlySpan<byte> psk)
    {
        if (psk.Length != PskLength)
        {
            throw new ArgumentException(Strings.PskSize(PskLength), nameof(psk));
        }
    }
}
