using ClipBridge.Localization;
using ClipBridge.Protocol;

namespace ClipBridge;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Any(a => string.Equals(a, "--probe", StringComparison.OrdinalIgnoreCase)))
        {
            return RunBluetoothProbeAsync().GetAwaiter().GetResult();
        }

        using var singleInstance = new Mutex(initiallyOwned: true, "Local\\ClipBridgeV2SingleInstance", out bool createdNew);
        if (!createdNew)
        {
            MessageBox.Show(
                Strings.AlreadyRunning,
                "ClipBridge",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return 0;
        }

        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
        return 0;
    }

    private static async Task<int> RunBluetoothProbeAsync()
    {
        try
        {
            var report = await BleReceiverService.ProbeHardwareAsync();
            Console.WriteLine($"AdapterFound={report.AdapterFound}");
            Console.WriteLine($"IsLowEnergySupported={report.IsLowEnergySupported}");
            Console.WriteLine($"IsPeripheralRoleSupported={report.IsPeripheralRoleSupported}");
            Console.WriteLine($"IsRadioOn={report.IsRadioOn}");
            Console.WriteLine($"Summary={report.Summary}");

            if (!report.IsPeripheralRoleSupported || !report.IsRadioOn)
            {
                return 2;
            }

            // Test creating & starting a temporary GATT Peripheral service (verifies unpackaged execution works!)
            var testPsk = ClipBridgeCrypto.GeneratePsk();
            var profile = ClipBridgeCrypto.DeriveBleProfile(testPsk);
            using var svc = new BleReceiverService(testPsk, _ => Task.FromResult(true));
            svc.StatusChanged += (msg, active) => Console.WriteLine($"StatusEvent: active={active}, msg={msg}");
            svc.SecurityLog += msg => Console.WriteLine($"Log: {msg}");
            await svc.StartAsync(profile, requireBleLinkEncryption: false);
            await Task.Delay(1200);
            Console.WriteLine($"UnpackagedGattStart=OK (Status={svc.CurrentAdvertisementStatus}, IsAdvertising={svc.IsAdvertising}, Fingerprint={profile.KeyFingerprint})");
            svc.Stop();
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"ProbeError={ex.GetType().Name}: {ex.Message}");
            return 1;
        }
    }
}
