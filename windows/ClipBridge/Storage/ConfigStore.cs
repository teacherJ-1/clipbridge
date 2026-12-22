using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text.Json;
using ClipBridge.Protocol;

namespace ClipBridge.Storage;

public sealed class AppSettings
{
    public bool AutoStartAdvertising { get; set; } = true;
    public bool StealthAutoPause { get; set; } = false;
    public int StealthWindowSeconds { get; set; } = 60;
    public bool RequireBleLinkEncryption { get; set; } = false;
    public bool MaskClipboardPreview { get; set; } = true;
    public bool ShowBalloonNotification { get; set; } = true;
    public string Language { get; set; } = "en";
}

public sealed class ConfigStore
{
    private sealed class StoredConfig
    {
        public string? ProtectedPskBase64 { get; set; }
        public AppSettings Settings { get; set; } = new();
    }

    private readonly string configDirectory;
    private readonly string configFilePath;

    public ConfigStore(string? baseDirectory = null)
    {
        configDirectory = baseDirectory ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ClipBridge");
        configFilePath = Path.Combine(configDirectory, "config.json");
    }

    private static readonly object Gate = new();
    private const int CRYPTPROTECT_UI_FORBIDDEN = 1;

    public (byte[] Psk, AppSettings Settings, bool NewlyGenerated) LoadOrCreate()
    {
        lock (Gate)
        {
            Directory.CreateDirectory(configDirectory);
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    var stored = JsonSerializer.Deserialize<StoredConfig>(File.ReadAllText(configFilePath));
                    var encoded = stored?.ProtectedPskBase64 ?? throw new JsonException();
                    var key = UnprotectCurrentUser(Convert.FromBase64String(encoded));
                    if (key.Length == ClipBridgeCrypto.PskLength)
                        return (key, stored!.Settings ?? new(), false);
                    CryptographicOperations.ZeroMemory(key);
                    throw new CryptographicException();
                }
                catch (FileNotFoundException) { break; }
                catch (Exception ex) when (attempt < 3 && ex is IOException or UnauthorizedAccessException)
                {
                    Thread.Sleep(50);
                }
                catch (Exception ex) when (ex is JsonException or FormatException or CryptographicException)
                {
                    File.Copy(configFilePath, configFilePath + ".bak", true);
                    break;
                }
            }
            var fresh = ClipBridgeCrypto.GeneratePsk();
            var settings = new AppSettings();
            try { Save(fresh, settings); }
            catch { CryptographicOperations.ZeroMemory(fresh); throw; }
            return (fresh, settings, true);
        }
    }

    public void Save(byte[] psk, AppSettings settings)
    {
        lock (Gate)
        {
            Directory.CreateDirectory(configDirectory);
            var stored = new StoredConfig
            {
                ProtectedPskBase64 = Convert.ToBase64String(ProtectCurrentUser(psk)),
                Settings = settings
            };
            var tmp = Path.Combine(configDirectory, $"config.{Guid.NewGuid():N}.tmp");
            using (var stream = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write,
                       FileShare.None, 4096, FileOptions.WriteThrough))
            {
                try { JsonSerializer.Serialize(stream, stored); stream.Flush(true); }
                catch { stream.Dispose(); File.Delete(tmp); throw; }
            }
            try { File.Move(tmp, configFilePath, overwrite: true); }
            catch { File.Delete(tmp); throw; }
        }
    }

    private static void Release(DataBlob blob, bool local)
    {
        if (blob.Data == IntPtr.Zero) return;
        Marshal.Copy(new byte[blob.Size], 0, blob.Data, blob.Size);
        if (local) LocalFree(blob.Data);
        else Marshal.FreeHGlobal(blob.Data);
    }

    private static byte[] ProtectCurrentUser(byte[] plaintext)
    {
        var inputBlob = new DataBlob();
        var outputBlob = new DataBlob();
        try
        {
            inputBlob.Data = Marshal.AllocHGlobal(plaintext.Length);
            inputBlob.Size = plaintext.Length;
            Marshal.Copy(plaintext, 0, inputBlob.Data, plaintext.Length);

            if (!CryptProtectData(ref inputBlob, "ClipBridge PSK", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, ref outputBlob))
            {
                throw new CryptographicException(Marshal.GetLastWin32Error());
            }

            var result = new byte[outputBlob.Size];
            Marshal.Copy(outputBlob.Data, result, 0, outputBlob.Size);
            return result;
        }
        finally
        {
            Release(inputBlob, false);
            Release(outputBlob, true);
        }
    }

    private static byte[] UnprotectCurrentUser(byte[] ciphertext)
    {
        var inputBlob = new DataBlob();
        var outputBlob = new DataBlob();
        try
        {
            inputBlob.Data = Marshal.AllocHGlobal(ciphertext.Length);
            inputBlob.Size = ciphertext.Length;
            Marshal.Copy(ciphertext, 0, inputBlob.Data, ciphertext.Length);

            if (!CryptUnprotectData(ref inputBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, ref outputBlob))
            {
                throw new CryptographicException(Marshal.GetLastWin32Error());
            }

            var result = new byte[outputBlob.Size];
            Marshal.Copy(outputBlob.Data, result, 0, outputBlob.Size);
            return result;
        }
        finally
        {
            Release(inputBlob, false);
            Release(outputBlob, true);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int Size;
        public IntPtr Data;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(
        ref DataBlob pDataIn,
        string szDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        int dwFlags,
        ref DataBlob pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptUnprotectData(
        ref DataBlob pDataIn,
        IntPtr ppszDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        int dwFlags,
        ref DataBlob pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);
}
