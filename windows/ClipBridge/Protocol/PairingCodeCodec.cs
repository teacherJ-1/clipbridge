using ClipBridge.Localization;
using System.Text;
using static ClipBridge.Protocol.ClipBridgeCrypto;

namespace ClipBridge.Protocol;

internal static class PairingCodeCodec
{
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static string EncodeBase32(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return string.Empty;
        }

        var result = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0;
        int bitsLeft = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bitsLeft += 8;
            while (bitsLeft >= 5)
            {
                int index = (buffer >> (bitsLeft - 5)) & 0x1F;
                result.Append(Base32Alphabet[index]);
                bitsLeft -= 5;
            }
        }

        if (bitsLeft > 0)
        {
            int index = (buffer << (5 - bitsLeft)) & 0x1F;
            result.Append(Base32Alphabet[index]);
        }

        return result.ToString();
    }

    public static byte[] DecodeBase32(string input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            throw new FormatException(Strings.EmptyCode);
        }

        var cleaned = input.Trim();
        if (cleaned.StartsWith("cb2://pair/", StringComparison.OrdinalIgnoreCase))
        {
            cleaned = cleaned["cb2://pair/".Length..];
        }
        else if (cleaned.StartsWith("cb2://", StringComparison.OrdinalIgnoreCase))
        {
            cleaned = cleaned["cb2://".Length..];
        }
        else if (cleaned.StartsWith("cb2:", StringComparison.OrdinalIgnoreCase))
        {
            cleaned = cleaned[4..];
        }

        var output = new List<byte>((cleaned.Length * 5) / 8);
        int buffer = 0;
        int bitsLeft = 0;
        int symbolCount = 0;

        foreach (var ch in cleaned)
        {
            if (ch is '-' or ' ' or '_' or '\r' or '\n' or '\t' or '=')
            {
                continue;
            }

            var upper = char.ToUpperInvariant(ch);
            // Common human typo tolerance for manual entry (0->O, 1->I if ever typed? Keep strict RFC4648 except separators)
            int val = Base32Alphabet.IndexOf(upper);
            if (val < 0)
            {
                throw new FormatException(Strings.InvalidSymbol(ch));
            }

            buffer = ((buffer << 5) | val) & 0x7FFF;
            bitsLeft += 5;
            symbolCount++;
            if (bitsLeft >= 8)
            {
                output.Add((byte)((buffer >> (bitsLeft - 8)) & 0xFF));
                bitsLeft -= 8;
            }
        }

        if ((symbolCount * 5) / 8 != output.Count || bitsLeft >= 5 || (bitsLeft > 0 && (buffer & ((1 << bitsLeft) - 1)) != 0))
        {
            throw new FormatException(Strings.InvalidBase32);
        }

        return output.ToArray();
    }

    public static string FormatPairingCode(ReadOnlySpan<byte> psk)
    {
        ValidatePsk(psk);
        var raw = EncodeBase32(psk);
        var sb = new StringBuilder(raw.Length + 8);
        for (int i = 0; i < raw.Length; i++)
        {
            if (i > 0 && i % 4 == 0)
            {
                sb.Append('-');
            }
            sb.Append(raw[i]);
        }
        return sb.ToString();
    }

    public static string FormatPairingUri(ReadOnlySpan<byte> psk)
    {
        ValidatePsk(psk);
        return $"cb2://pair/{EncodeBase32(psk)}";
    }

    public static byte[] ParsePairingInput(string input)
    {
        var bytes = DecodeBase32(input);
        if (bytes.Length != PskLength)
        {
            throw new FormatException(Strings.PairingLength(PskLength, bytes.Length));
        }
        return bytes;
    }
}
