namespace ClipBridge.UI;

internal static class QrPenalty
{
    internal static int ComputePenalty(int size, bool[,] m)
    {
        int penalty = 0;

        // Rule 1: 5+ consecutive same-colored modules in row/col
        for (int r = 0; r < size; r++)
        {
            int runRow = 1, runCol = 1;
            for (int c = 1; c < size; c++)
            {
                if (m[r, c] == m[r, c - 1]) { runRow++; }
                else { if (runRow >= 5) penalty += 3 + (runRow - 5); runRow = 1; }

                if (m[c, r] == m[c - 1, r]) { runCol++; }
                else { if (runCol >= 5) penalty += 3 + (runCol - 5); runCol = 1; }
            }
            if (runRow >= 5) penalty += 3 + (runRow - 5);
            if (runCol >= 5) penalty += 3 + (runCol - 5);
        }

        // Rule 2: 2x2 blocks
        for (int r = 0; r < size - 1; r++)
        {
            for (int c = 0; c < size - 1; c++)
            {
                bool v = m[r, c];
                if (v == m[r, c + 1] && v == m[r + 1, c] && v == m[r + 1, c + 1])
                {
                    penalty += 3;
                }
            }
        }

        // Rule 4: balance of dark modules
        int dark = 0;
        for (int r = 0; r < size; r++)
        {
            for (int c = 0; c < size; c++)
            {
                if (m[r, c]) dark++;
            }
        }
        int k = Math.Abs(dark * 20 - size * size * 10) / (size * size);
        penalty += k * 10;

        return penalty + FinderPenalty(size, m);
    }

    internal static int FinderPenalty(int size, bool[,] m)
    {
        int penalty = 0;
        // Rule 3: finder-like patterns 10111010000 and 00001011101
        for (int y = 0; y < size; y++)
        {
            for (int x = 0; x <= size - 11; x++)
            {
                bool forward = true, reverse = true;
                const string pattern = "10111010000";
                for (int i = 0; i < 11; i++)
                {
                    bool bit = pattern[i] == '1';
                    forward &= m[y, x + i] == bit;
                    reverse &= m[y, x + i] == (pattern[10 - i] == '1');
                }
                if (forward) penalty += 40;
                if (reverse) penalty += 40;
            }
        }
        for (int x = 0; x < size; x++)
        {
            for (int y = 0; y <= size - 11; y++)
            {
                bool forward = true, reverse = true;
                const string pattern = "10111010000";
                for (int i = 0; i < 11; i++)
                {
                    forward &= m[y + i, x] == (pattern[i] == '1');
                    reverse &= m[y + i, x] == (pattern[10 - i] == '1');
                }
                if (forward) penalty += 40;
                if (reverse) penalty += 40;
            }
        }

        return penalty;
    }

}
