namespace ClipBridge.UI;

internal static class QrReedSolomon
{
    internal static byte[] BuildErrorCorrectedCodewords(byte[] dataCodewords, QrCodeGenerator.VersionSpec spec)
    {
        int dataPerBlock = spec.TotalDataCodewords / spec.BlockCount;
        var generator = ComputeReedSolomonGenerator(spec.EcCodewordsPerBlock);

        var dataBlocks = new byte[spec.BlockCount][];
        var ecBlocks = new byte[spec.BlockCount][];

        for (int b = 0; b < spec.BlockCount; b++)
        {
            dataBlocks[b] = new byte[dataPerBlock];
            Array.Copy(dataCodewords, b * dataPerBlock, dataBlocks[b], 0, dataPerBlock);
            ecBlocks[b] = ComputeReedSolomonRemainder(dataBlocks[b], generator);
        }

        var result = new List<byte>(spec.TotalDataCodewords + spec.BlockCount * spec.EcCodewordsPerBlock);
        for (int i = 0; i < dataPerBlock; i++)
        {
            for (int b = 0; b < spec.BlockCount; b++)
            {
                result.Add(dataBlocks[b][i]);
            }
        }
        for (int i = 0; i < spec.EcCodewordsPerBlock; i++)
        {
            for (int b = 0; b < spec.BlockCount; b++)
            {
                result.Add(ecBlocks[b][i]);
            }
        }

        return result.ToArray();
    }

    private static byte[] ComputeReedSolomonGenerator(int degree)
    {
        var poly = new byte[degree];
        poly[degree - 1] = 1;
        byte root = 1;
        for (int i = 0; i < degree; i++)
        {
            for (int j = 0; j < degree; j++)
            {
                poly[j] = GfMultiply(poly[j], root);
                if (j + 1 < degree)
                {
                    poly[j] ^= poly[j + 1];
                }
            }
            root = GfMultiply(root, 0x02);
        }
        return poly;
    }

    private static byte[] ComputeReedSolomonRemainder(byte[] data, byte[] generator)
    {
        var remainder = new byte[generator.Length];
        foreach (var b in data)
        {
            byte factor = (byte)(b ^ remainder[0]);
            Array.Copy(remainder, 1, remainder, 0, remainder.Length - 1);
            remainder[^1] = 0;
            for (int i = 0; i < generator.Length; i++)
            {
                remainder[i] ^= GfMultiply(generator[i], factor);
            }
        }
        return remainder;
    }

    private static byte GfMultiply(byte x, byte y)
    {
        int z = 0;
        for (int i = 7; i >= 0; i--)
        {
            z = (z << 1) ^ ((z >> 7) * 0x11D);
            z ^= ((y >> i) & 1) * x;
        }
        return (byte)z;
    }

}
