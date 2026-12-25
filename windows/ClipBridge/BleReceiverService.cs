using ClipBridge.Localization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.WindowsRuntime;
using ClipBridge.Protocol;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Devices.Radios;
using Windows.Storage.Streams;

namespace ClipBridge;

public sealed class BleReceiverService : IDisposable
{
    private readonly SecureSessionManager sessionManager;
    private readonly Func<string, Task<bool>> onClipboardTextReceived;
    private GattServiceProvider? serviceProvider;
    private GattLocalCharacteristic? writeCharacteristic;
    private GattLocalCharacteristic? notifyCharacteristic;
    private readonly HashSet<string> subscribedDeviceIds = new(StringComparer.Ordinal);
    private ushort nextNotifyMessageId = 1;
    private bool disposed;
    private readonly SemaphoreSlim notifyLock = new(1, 1);
    private readonly SemaphoreSlim lifecycleLock = new(1, 1);

    public event Action<string, bool>? StatusChanged;
    public event Action<string>? SecurityLog;
    public event Action<int>? SubscribedClientCountChanged;

    public bool IsAdvertising => serviceProvider is not null && serviceProvider.AdvertisementStatus is
        GattServiceProviderAdvertisementStatus.Created or
        GattServiceProviderAdvertisementStatus.Started or
        GattServiceProviderAdvertisementStatus.StartedWithoutAllAdvertisementData;

    public GattServiceProviderAdvertisementStatus? CurrentAdvertisementStatus => serviceProvider?.AdvertisementStatus;

    public int AuthenticatedClients => sessionManager.AuthenticatedSessionCount;

    public BleReceiverService(
        byte[] psk,
        Func<string, Task<bool>> onClipboardTextReceived)
    {
        sessionManager = new SecureSessionManager(psk);
        this.onClipboardTextReceived = onClipboardTextReceived;
    }

    public static Task<BluetoothHardwareReport> ProbeHardwareAsync() => BluetoothHardwareProbe.ProbeHardwareAsync();

    public void UpdatePsk(byte[] newPsk)
    {
        sessionManager.UpdatePsk(newPsk);
    }

    public async Task StartAsync(DerivedBleProfile profile, bool requireBleLinkEncryption)
    {
        await lifecycleLock.WaitAsync();
        try
        {
        StopCore();

        var hw = await ProbeHardwareAsync();
        if (!hw.AdapterFound || !hw.IsLowEnergySupported || !hw.IsPeripheralRoleSupported)
        {
            throw new InvalidOperationException(hw.Summary);
        }

        if (!hw.IsRadioOn)
        {
            throw new InvalidOperationException(hw.Summary);
        }

        var result = await GattServiceProvider.CreateAsync(profile.ServiceId);
        if (result.Error != BluetoothError.Success || result.ServiceProvider is null)
        {
            throw new InvalidOperationException(Strings.ServiceError(result.Error));
        }

        var protectionLevel = requireBleLinkEncryption
            ? GattProtectionLevel.EncryptionRequired
            : GattProtectionLevel.Plain;

        // Intentionally omit UserDescription to prevent BLE GATT scanners from fingerprinting ClipBridge
        var writeParams = new GattLocalCharacteristicParameters
        {
            CharacteristicProperties = GattCharacteristicProperties.Write,
            WriteProtectionLevel = protectionLevel
        };

        var writeResult = await result.ServiceProvider.Service.CreateCharacteristicAsync(
            profile.WriteCharacteristicId,
            writeParams);
        if (writeResult.Error != BluetoothError.Success || writeResult.Characteristic is null)
        {
            throw new InvalidOperationException(Strings.WriteError(writeResult.Error));
        }

        var notifyParams = new GattLocalCharacteristicParameters
        {
            CharacteristicProperties = GattCharacteristicProperties.Notify,
            ReadProtectionLevel = protectionLevel
        };

        var notifyResult = await result.ServiceProvider.Service.CreateCharacteristicAsync(
            profile.NotifyCharacteristicId,
            notifyParams);
        if (notifyResult.Error != BluetoothError.Success || notifyResult.Characteristic is null)
        {
            throw new InvalidOperationException(Strings.NotifyError(notifyResult.Error));
        }

        serviceProvider = result.ServiceProvider;
        writeCharacteristic = writeResult.Characteristic;
        notifyCharacteristic = notifyResult.Characteristic;

        serviceProvider.AdvertisementStatusChanged += OnAdvertisementStatusChanged;
        writeCharacteristic.WriteRequested += OnWriteRequested;
        notifyCharacteristic.SubscribedClientsChanged += OnSubscribedClientsChanged;

        serviceProvider.StartAdvertising(new GattServiceProviderAdvertisingParameters
        {
            IsConnectable = true,
            IsDiscoverable = true
        });

        SecurityLog?.Invoke(Strings.ServiceStarted(profile.KeyFingerprint));
        StatusChanged?.Invoke(Strings.WaitingForPhone, true);
        }
        finally { lifecycleLock.Release(); }
    }

    public void Stop()
    {
        lifecycleLock.Wait();
        try { StopCore(); }
        finally { lifecycleLock.Release(); }
    }

    private void StopCore()
    {
        if (writeCharacteristic is not null)
        {
            writeCharacteristic.WriteRequested -= OnWriteRequested;
        }
        if (notifyCharacteristic is not null)
        {
            notifyCharacteristic.SubscribedClientsChanged -= OnSubscribedClientsChanged;
        }
        if (serviceProvider is not null)
        {
            serviceProvider.AdvertisementStatusChanged -= OnAdvertisementStatusChanged;
            try
            {
                serviceProvider.StopAdvertising();
            }
            catch
            {
                // Ignore if radio already turned off
            }
        }

        writeCharacteristic = null;
        notifyCharacteristic = null;
        serviceProvider = null;
        lock (subscribedDeviceIds) subscribedDeviceIds.Clear();
        sessionManager.DisconnectAllDevices();
        SubscribedClientCountChanged?.Invoke(0);
    }

    private void OnAdvertisementStatusChanged(GattServiceProvider sender, GattServiceProviderAdvertisementStatusChangedEventArgs args)
    {
        switch (args.Status)
        {
            case GattServiceProviderAdvertisementStatus.Started:
            case GattServiceProviderAdvertisementStatus.StartedWithoutAllAdvertisementData:
                StatusChanged?.Invoke(Strings.AdvertisingForPhone, true);
                break;
            case GattServiceProviderAdvertisementStatus.Stopped:
                StatusChanged?.Invoke(Strings.HiddenRadio, false);
                break;
            case GattServiceProviderAdvertisementStatus.Aborted:
                if (args.Error != BluetoothError.Success)
                {
                    SecurityLog?.Invoke(Strings.AdvertisingError(args.Error));
                    StatusChanged?.Invoke(Strings.AdvertisingStopped(args.Error), false);
                }
                break;
        }
    }

    private void OnSubscribedClientsChanged(GattLocalCharacteristic sender, object args)
    {
        var currentIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var client in sender.SubscribedClients)
        {
            if (!string.IsNullOrEmpty(client.Session?.DeviceId?.Id))
            {
                currentIds.Add(client.Session.DeviceId.Id);
            }
        }

        lock (subscribedDeviceIds)
        {
            foreach (var oldId in subscribedDeviceIds)
            {
                if (!currentIds.Contains(oldId))
                {
                    sessionManager.DisconnectDevice(oldId);
                }
            }
            subscribedDeviceIds.Clear();
            foreach (var id in currentIds)
            {
                subscribedDeviceIds.Add(id);
            }
        }

        var count = currentIds.Count;
        SubscribedClientCountChanged?.Invoke(count);
        if (count == 0)
        {
            SecurityLog?.Invoke(Strings.PhoneDisconnected);
        }
    }

    private async void OnWriteRequested(GattLocalCharacteristic sender, GattWriteRequestedEventArgs args)
    {
        var deferral = args.GetDeferral();
        GattWriteRequest? request = null;
        try
        {
            request = await args.GetRequestAsync();
            if (request is null)
            {
                return;
            }

            if (disposed)
            {
                return;
            }

            // Use a stable fallback bucket when Session is absent so per-write probes cannot bypass rate limiting.
            var deviceId = !string.IsNullOrEmpty(args.Session?.DeviceId?.Id)
                ? args.Session.DeviceId.Id
                : args.Session is not null
                    ? $"anon-session-{RuntimeHelpers.GetHashCode(args.Session)}"
                    : "anon-unknown";
            var reader = DataReader.FromBuffer(request.Value);
            var bytes = new byte[reader.UnconsumedBufferLength];
            reader.ReadBytes(bytes);

            var result = sessionManager.ProcessIncomingChunk(deviceId, bytes);

            if (!result.Accepted)
            {
                if (!string.IsNullOrEmpty(result.SecurityAlert))
                {
                    SecurityLog?.Invoke(result.SecurityAlert);
                }

                // Always respond with a generic ATT error so legitimate clients don't hang and probers get zero detail
                if (request.Option == GattWriteOption.WriteWithResponse)
                {
                    request.RespondWithProtocolError(GattProtocolError.InsufficientAuthorization);
                }
                return;
            }

            if (request.Option == GattWriteOption.WriteWithResponse)
            {
                request.Respond();
            }

            if (result.ResponseMessage is not null)
            {
                if (result.ResponseMessage[0] == (byte)MessageType.SessionReady)
                {
                    SecurityLog?.Invoke(Strings.MutualAuthSuccess);
                    StatusChanged?.Invoke(Strings.ReadyToReceive, true);
                }

                await SendNotificationToDeviceAsync(deviceId, result.ResponseMessage);
            }

            if (result.ReceivedText is not null)
            {
                bool ok = await onClipboardTextReceived(result.ReceivedText);
                var ack = sessionManager.BuildAuthenticatedClipAck(deviceId, result.ReceivedSequence, ok ? (byte)0x00 : (byte)0x01);
                if (ack is not null) await SendNotificationToDeviceAsync(deviceId, ack);
            }
        }
        catch (Exception ex)
        {
            SecurityLog?.Invoke(Strings.RequestError(ex.Message));
            if (request is not null && request.Option == GattWriteOption.WriteWithResponse)
            {
                try
                {
                    request.RespondWithProtocolError(GattProtocolError.UnlikelyError);
                }
                catch
                {
                    // Ignore double-response errors
                }
            }
        }
        finally
        {
            deferral.Complete();
        }
    }

    private async Task SendNotificationToDeviceAsync(string deviceId, byte[] message)
    {
        if (disposed) return;
        bool entered = false;
        try
        {
            await notifyLock.WaitAsync();
            entered = true;
            var notify = notifyCharacteristic;
            if (notify is null || disposed)
            {
                return;
            }

            GattSubscribedClient? targetClient = null;
            foreach (var client in notify.SubscribedClients)
            {
                if (string.Equals(client.Session?.DeviceId?.Id, deviceId, StringComparison.Ordinal))
                {
                    targetClient = client;
                    break;
                }
            }

            if (targetClient is null)
            {
                return;
            }

            // ATT notification overhead is 3 bytes
            int maxPdu = targetClient.Session?.MaxPduSize ?? 23;
            int maxChunkBytes = Math.Max(20, maxPdu - 3);
            ushort messageId = nextNotifyMessageId++;
            if (nextNotifyMessageId == 0) nextNotifyMessageId = 1;

            var chunks = ChunkCodec.Split(messageId, message, maxChunkBytes);
            foreach (var chunk in chunks)
            {
                var notifyResult = await notify.NotifyValueAsync(chunk.AsBuffer(), targetClient);
                if (notifyResult.Status != GattCommunicationStatus.Success)
                {
                    SecurityLog?.Invoke(Strings.NotifyInterrupted(notifyResult.Status));
                    break;
                }
            }
        }
        catch (ObjectDisposedException) when (disposed)
        {
            // Shutdown raced with an in-flight notification.
        }
        finally
        {
            if (entered)
            {
                try { notifyLock.Release(); }
                catch (ObjectDisposedException) { }
            }
        }
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed = true;
        Stop();
        sessionManager.Dispose();
        notifyLock.Dispose();
        lifecycleLock.Dispose();
    }
}
