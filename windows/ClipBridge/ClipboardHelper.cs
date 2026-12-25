using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;

namespace ClipBridge;

internal static class ClipboardHelper
{
    private const uint CfUnicodeText = 13;
    private const uint GmemMoveable = 0x0002;
    private const int DefaultRetryCount = 8;
    private const int DefaultRetryDelayMs = 25;

    private static readonly (string Name, uint Value)[] ExclusionFormats =
    [
        ("CanIncludeInClipboardHistory", 0u),
        ("CanUploadToCloudClipboard", 0u),
        ("ExcludeClipboardContentFromMonitorProcessing", 1u)
    ];

    public static bool TrySetText(IntPtr ownerHwnd, string text, bool excludeFromHistory, out uint sequenceNumber)
    {
        sequenceNumber = 0;
        if (!TryOpenClipboardWithRetry(ownerHwnd))
        {
            return false;
        }

        try
        {
            if (!EmptyClipboard())
            {
                return false;
            }

            var utf16Bytes = Encoding.Unicode.GetBytes(text + "\0");
            if (!SetClipboardBytes(CfUnicodeText, utf16Bytes))
            {
                return false;
            }

            if (excludeFromHistory)
            {
                var dword = new byte[4];
                foreach (var (name, value) in ExclusionFormats)
                {
                    uint format = RegisterClipboardFormat(name);
                    if (format == 0)
                    {
                        EmptyClipboard();
                        return false;
                    }
                    BinaryPrimitives.WriteUInt32LittleEndian(dword, value);
                    if (!SetClipboardBytes(format, dword))
                    {
                        EmptyClipboard();
                        return false;
                    }
                }
            }

            sequenceNumber = GetClipboardSequenceNumber();
            return true;
        }
        finally
        {
            CloseClipboard();
        }
    }

    public static bool TryClearIfUnchanged(IntPtr ownerHwnd, uint expectedSequenceNumber)
    {
        if (GetClipboardSequenceNumber() != expectedSequenceNumber)
        {
            return false;
        }

        if (!TryOpenClipboardWithRetry(ownerHwnd))
        {
            return false;
        }

        try
        {
            if (GetClipboardSequenceNumber() != expectedSequenceNumber)
            {
                return false;
            }
            return EmptyClipboard();
        }
        finally
        {
            CloseClipboard();
        }
    }

    private static bool TryOpenClipboardWithRetry(IntPtr ownerHwnd)
    {
        for (int i = 0; i < DefaultRetryCount; i++)
        {
            if (OpenClipboard(ownerHwnd))
            {
                return true;
            }
            if (i + 1 < DefaultRetryCount)
            {
                Thread.Sleep(DefaultRetryDelayMs);
            }
        }
        return false;
    }

    private static bool SetClipboardBytes(uint format, byte[] data)
    {
        IntPtr hGlobal = GlobalAlloc(GmemMoveable, (UIntPtr)data.Length);
        if (hGlobal == IntPtr.Zero)
        {
            return false;
        }

        IntPtr locked = GlobalLock(hGlobal);
        if (locked == IntPtr.Zero)
        {
            GlobalFree(hGlobal);
            return false;
        }

        try
        {
            Marshal.Copy(data, 0, locked, data.Length);
        }
        finally
        {
            GlobalUnlock(hGlobal);
        }

        if (SetClipboardData(format, hGlobal) == IntPtr.Zero)
        {
            GlobalFree(hGlobal);
            return false;
        }

        // Ownership transfers to the OS once SetClipboardData succeeds.
        return true;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool OpenClipboard(IntPtr hWndNewOwner);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool EmptyClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetClipboardData(uint uFormat, IntPtr hMem);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint RegisterClipboardFormat(string lpszFormat);

    [DllImport("user32.dll")]
    private static extern uint GetClipboardSequenceNumber();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalAlloc(uint uFlags, UIntPtr dwBytes);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalLock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GlobalUnlock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalFree(IntPtr hMem);
}
