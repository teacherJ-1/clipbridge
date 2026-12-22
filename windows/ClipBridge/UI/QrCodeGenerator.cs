using ClipBridge.Localization;
using System.Text;

namespace ClipBridge.UI;

/// <summary>
/// Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level M, Versions 1-4).
/// Sufficient for up to 62 UTF-8 bytes (ClipBridge pairing URI is 30 bytes -> Version 3, 29x29).
/// </summary>
public static class QrCodeGenerator
{
    internal readonly record struct VersionSpec(
        int Version,
        int Size,
        int TotalDataCodewords,
        int EcCodewordsPerBlock,
        int BlockCount,
        int[] AlignmentCenters);

    private static readonly VersionSpec[] Versions =
    [
        new(1, 21, 16, 10, 1, []),
        new(2, 25, 28, 16, 1, [6, 18]),
        new(3, 29, 44, 26, 1, [6, 22]),
        new(4, 33, 64, 18, 2, [6, 26])
    ];

    public static bool[,] Encode(string text)
    {
        var payload = Encoding.UTF8.GetBytes(text);
        VersionSpec spec = default;
        bool found = false;
        foreach (var candidate in Versions)
        {
            // Byte mode overhead: 4-bit mode + 8-bit length = 12 bits (1.5 bytes) -> need ceil((12 + 8*n)/8) <= TotalDataCodewords
            if (payload.Length + 2 <= candidate.TotalDataCodewords)
            {
                spec = candidate;
                found = true;
                break;
            }
        }

        if (!found)
        {
            throw new ArgumentException(Strings.QrLimit, nameof(text));
        }

        var dataCodewords = BuildDataCodewords(payload, spec.TotalDataCodewords);
        var finalCodewords = QrReedSolomon.BuildErrorCorrectedCodewords(dataCodewords, spec);

        var modules = new bool[spec.Size, spec.Size];
        var isFunction = new bool[spec.Size, spec.Size];

        DrawFunctionPatterns(spec, modules, isFunction);
        PlaceDataBits(spec.Size, finalCodewords, modules, isFunction);

        int bestMask = 0;
        int bestPenalty = int.MaxValue;
        bool[,]? bestMatrix = null;

        for (int mask = 0; mask < 8; mask++)
        {
            var candidateMatrix = (bool[,])modules.Clone();
            ApplyMask(spec.Size, candidateMatrix, isFunction, mask);
            DrawFormatBits(spec.Size, candidateMatrix, mask);
            int penalty = QrPenalty.ComputePenalty(spec.Size, candidateMatrix);
            if (penalty < bestPenalty)
            {
                bestPenalty = penalty;
                bestMask = mask;
                bestMatrix = candidateMatrix;
            }
        }

        _ = bestMask;
        return bestMatrix!;
    }

    public static Bitmap RenderBitmap(string text, int pixelsPerModule = 6, int quietZoneModules = 4)
    {
        var matrix = Encode(text);
        int size = matrix.GetLength(0);
        quietZoneModules = Math.Max(4, quietZoneModules);
        int imgSize = (size + quietZoneModules * 2) * pixelsPerModule;
        var bitmap = new Bitmap(imgSize, imgSize);
        using var g = Graphics.FromImage(bitmap);
        g.Clear(Color.White);
        using var darkBrush = new SolidBrush(Color.Black);
        for (int r = 0; r < size; r++)
        {
            for (int c = 0; c < size; c++)
            {
                if (matrix[r, c])
                {
                    g.FillRectangle(
                        darkBrush,
                        (c + quietZoneModules) * pixelsPerModule,
                        (r + quietZoneModules) * pixelsPerModule,
                        pixelsPerModule,
                        pixelsPerModule);
                }
            }
        }
        return bitmap;
    }

    private static byte[] BuildDataCodewords(byte[] payload, int totalDataCodewords)
    {
        var bits = new List<bool>(totalDataCodewords * 8);
        AppendBits(bits, 0b0100, 4); // Byte mode
        AppendBits(bits, payload.Length, 8);
        foreach (var b in payload)
        {
            AppendBits(bits, b, 8);
        }

        int capacityBits = totalDataCodewords * 8;
        int terminator = Math.Min(4, capacityBits - bits.Count);
        AppendBits(bits, 0, terminator);

        while (bits.Count % 8 != 0)
        {
            bits.Add(false);
        }

        var codewords = new byte[totalDataCodewords];
        int byteCount = bits.Count / 8;
        for (int i = 0; i < byteCount; i++)
        {
            byte value = 0;
            for (int bit = 0; bit < 8; bit++)
            {
                value = (byte)((value << 1) | (bits[i * 8 + bit] ? 1 : 0));
            }
            codewords[i] = value;
        }

        byte[] pads = [0xEC, 0x11];
        for (int i = byteCount, p = 0; i < totalDataCodewords; i++, p ^= 1)
        {
            codewords[i] = pads[p];
        }

        return codewords;
    }

    private static void DrawFunctionPatterns(VersionSpec spec, bool[,] modules, bool[,] isFunction)
    {
        int size = spec.Size;

        // Timing patterns
        for (int i = 0; i < size; i++)
        {
            SetFunction(modules, isFunction, 6, i, i % 2 == 0);
            SetFunction(modules, isFunction, i, 6, i % 2 == 0);
        }

        // 3 Finder patterns + separators
        DrawFinder(modules, isFunction, 3, 3, size);
        DrawFinder(modules, isFunction, 3, size - 4, size);
        DrawFinder(modules, isFunction, size - 4, 3, size);

        // Alignment patterns
        int n = spec.AlignmentCenters.Length;
        for (int i = 0; i < n; i++)
        {
            for (int j = 0; j < n; j++)
            {
                if ((i == 0 && j == 0) || (i == 0 && j == n - 1) || (i == n - 1 && j == 0))
                {
                    continue;
                }
                DrawAlignment(modules, isFunction, spec.AlignmentCenters[i], spec.AlignmentCenters[j]);
            }
        }

        // Reserve format information areas + dark module
        DrawFormatBits(size, modules, mask: 0, isFunction: isFunction);
    }

    private static void DrawFinder(bool[,] modules, bool[,] isFunction, int centerR, int centerC, int size)
    {
        for (int dr = -4; dr <= 4; dr++)
        {
            for (int dc = -4; dc <= 4; dc++)
            {
                int r = centerR + dr;
                int c = centerC + dc;
                if (r < 0 || r >= size || c < 0 || c >= size)
                {
                    continue;
                }
                int dist = Math.Max(Math.Abs(dr), Math.Abs(dc));
                bool dark = dist != 2 && dist != 4;
                SetFunction(modules, isFunction, r, c, dark);
            }
        }
    }

    private static void DrawAlignment(bool[,] modules, bool[,] isFunction, int centerR, int centerC)
    {
        for (int dr = -2; dr <= 2; dr++)
        {
            for (int dc = -2; dc <= 2; dc++)
            {
                int dist = Math.Max(Math.Abs(dr), Math.Abs(dc));
                SetFunction(modules, isFunction, centerR + dr, centerC + dc, dist != 1);
            }
        }
    }

    private static void DrawFormatBits(int size, bool[,] modules, int mask, bool[,]? isFunction = null)
    {
        // ECC Level M = 00
        int data = (0b00 << 3) | mask;
        int rem = data;
        for (int i = 0; i < 10; i++)
        {
            rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        }
        int bits = ((data << 10) | rem) ^ 0x5412;

        // First copy around top-left finder (bit 14 = MSB at (8,0), bit 0 = LSB at (0,8))
        for (int i = 0; i <= 5; i++)
        {
            SetFormatModule(modules, isFunction, 8, i, ((bits >> (14 - i)) & 1) != 0);
        }
        SetFormatModule(modules, isFunction, 8, 7, ((bits >> 8) & 1) != 0);
        SetFormatModule(modules, isFunction, 8, 8, ((bits >> 7) & 1) != 0);
        SetFormatModule(modules, isFunction, 7, 8, ((bits >> 6) & 1) != 0);
        for (int i = 0; i <= 5; i++)
        {
            SetFormatModule(modules, isFunction, 5 - i, 8, ((bits >> (5 - i)) & 1) != 0);
        }

        // Second copy: bottom-left (bits 14..8) + dark module + top-right (bits 7..0)
        for (int i = 0; i <= 6; i++)
        {
            SetFormatModule(modules, isFunction, size - 1 - i, 8, ((bits >> (14 - i)) & 1) != 0);
        }
        SetFormatModule(modules, isFunction, size - 8, 8, true); // Always dark module
        for (int i = 0; i <= 7; i++)
        {
            SetFormatModule(modules, isFunction, 8, size - 8 + i, ((bits >> (7 - i)) & 1) != 0);
        }
    }

    private static void PlaceDataBits(int size, byte[] codewords, bool[,] modules, bool[,] isFunction)
    {
        int bitIndex = 0;
        int totalBits = codewords.Length * 8;
        bool upward = true;

        for (int right = size - 1; right >= 1; right -= 2)
        {
            if (right == 6)
            {
                right = 5; // Skip vertical timing pattern
            }

            for (int vert = 0; vert < size; vert++)
            {
                int r = upward ? (size - 1 - vert) : vert;
                for (int j = 0; j < 2; j++)
                {
                    int c = right - j;
                    if (!isFunction[r, c])
                    {
                        bool bit = false;
                        if (bitIndex < totalBits)
                        {
                            bit = ((codewords[bitIndex >> 3] >> (7 - (bitIndex & 7))) & 1) != 0;
                            bitIndex++;
                        }
                        modules[r, c] = bit;
                    }
                }
            }
            upward = !upward;
        }
    }

    private static void ApplyMask(int size, bool[,] modules, bool[,] isFunction, int mask)
    {
        for (int r = 0; r < size; r++)
        {
            for (int c = 0; c < size; c++)
            {
                if (isFunction[r, c]) continue;
                bool invert = mask switch
                {
                    0 => (r + c) % 2 == 0,
                    1 => r % 2 == 0,
                    2 => c % 3 == 0,
                    3 => (r + c) % 3 == 0,
                    4 => ((r / 2) + (c / 3)) % 2 == 0,
                    5 => ((r * c) % 2) + ((r * c) % 3) == 0,
                    6 => (((r * c) % 2) + ((r * c) % 3)) % 2 == 0,
                    7 => (((r + c) % 2) + ((r * c) % 3)) % 2 == 0,
                    _ => false
                };
                if (invert)
                {
                    modules[r, c] = !modules[r, c];
                }
            }
        }
    }

    private static void SetFunction(bool[,] modules, bool[,] isFunction, int r, int c, bool dark)
    {
        modules[r, c] = dark;
        isFunction[r, c] = true;
    }

    private static void SetFormatModule(bool[,] modules, bool[,]? isFunction, int r, int c, bool dark)
    {
        modules[r, c] = dark;
        if (isFunction is not null)
        {
            isFunction[r, c] = true;
        }
    }

    private static void AppendBits(List<bool> bits, int value, int bitLength)
    {
        for (int i = bitLength - 1; i >= 0; i--)
        {
            bits.Add(((value >> i) & 1) != 0);
        }
    }
}
