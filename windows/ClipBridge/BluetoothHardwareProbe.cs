using ClipBridge.Localization;
using Windows.Devices.Bluetooth;
using Windows.Devices.Radios;

namespace ClipBridge;

public sealed record BluetoothHardwareReport(
    bool AdapterFound,
    bool IsLowEnergySupported,
    bool IsPeripheralRoleSupported,
    bool IsRadioOn,
    string Summary);

internal static class BluetoothHardwareProbe
{
    public static async Task<BluetoothHardwareReport> ProbeHardwareAsync()
    {
        var adapter = await BluetoothAdapter.GetDefaultAsync();
        if (adapter is null)
        {
            return new BluetoothHardwareReport(false, false, false, false, Strings.NoAdapter);
        }

        bool radioOn = false;
        try
        {
            var radio = await adapter.GetRadioAsync();
            radioOn = radio?.State == RadioState.On;
        }
        catch
        {
            radioOn = true; // Some drivers don't expose Radio API even when BT is on
        }

        if (!adapter.IsLowEnergySupported)
        {
            return new BluetoothHardwareReport(true, false, false, radioOn, Strings.NoLowEnergy);
        }

        if (!adapter.IsPeripheralRoleSupported)
        {
            return new BluetoothHardwareReport(true, true, false, radioOn, Strings.NoPeripheral);
        }

        if (!radioOn)
        {
            return new BluetoothHardwareReport(true, true, true, false, Strings.RadioDisabled);
        }

        return new BluetoothHardwareReport(true, true, true, true, Strings.RadioReady);
    }
}
