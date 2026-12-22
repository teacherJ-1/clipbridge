using System.Text;
using System.Reflection;
using System.Security.Cryptography;
using ClipBridge.Localization;
using ClipBridge.Protocol;
using ClipBridge.Storage;
using ClipBridge.UI;

namespace ClipBridge;

internal sealed partial class MainForm : Form
{
    private async Task ToggleReceivingAsync()
    {
        if (receiver.IsAdvertising)
        {
            StopReceiving(Strings.LogStoppedManual);
        }
        else
        {
            await StartReceivingAsync(isStealthWake: settings.StealthAutoPause);
        }
    }

    private async Task StartReceivingAsync(bool isStealthWake)
    {
        toggleButton.Enabled = false;
        stealthWakeButton.Enabled = false;
        try
        {
            await receiver.StartAsync(profile, settings.RequireBleLinkEncryption);
            UpdateTrayIcon(active: true);
            if (isStealthWake || settings.StealthAutoPause)
            {
                stealthRemainingSeconds = Math.Clamp(settings.StealthWindowSeconds, 15, 600);
                stealthTimer.Start();
                UpdateStealthStatusText();
            }
            else
            {
                stealthTimer.Stop();
                SetStatus(Strings.StatusAdvertising, Strings.StatusAdvertisingDetail, isActive: true);
            }
        }
        catch (Exception ex)
        {
            stealthTimer.Stop();
            receiver.Stop();
            UpdateTrayIcon(active: false);
            SetStatus(Strings.StatusStartFailed, ex.Message, isActive: false);
            AppendLog(Strings.LogStartFailed(ex.Message));
        }
        finally
        {
            toggleButton.Enabled = true;
            stealthWakeButton.Enabled = true;
            toggleButton.Text = receiver.IsAdvertising ? Strings.BtnStop : Strings.BtnStart;
        }
    }

    private void StopReceiving(string detailMessage)
    {
        stealthTimer.Stop();
        receiver.Stop();
        UpdateTrayIcon(active: false);
        SetStatus(Strings.StatusHidden, detailMessage, isActive: false);
        toggleButton.Text = Strings.BtnStart;
        AppendLog(detailMessage);
    }

    private void OnStealthTimerTick(object? sender, EventArgs e)
    {
        if (!receiver.IsAdvertising)
        {
            stealthTimer.Stop();
            return;
        }

        stealthRemainingSeconds--;
        if (stealthRemainingSeconds <= 0)
        {
            StopReceiving(Strings.LogStealthExpired);
            return;
        }

        UpdateStealthStatusText();
    }

    private void UpdateStealthStatusText()
    {
        SetStatus(
            Strings.StatusStealthActive(stealthRemainingSeconds),
            Strings.StatusStealthActiveDetail,
            isActive: true);
    }

    private async void OnSecurityOptionChanged(object? sender, EventArgs e)
    {
        if (isInitializingControls) return;
        try
        {
            bool linkEncryptionChanged = settings.RequireBleLinkEncryption != bleEncryptionCheckBox.Checked;
            settings.StealthAutoPause = stealthCheckBox.Checked;
            settings.RequireBleLinkEncryption = bleEncryptionCheckBox.Checked;
            settings.MaskClipboardPreview = maskPreviewCheckBox.Checked;
            configStore.Save(psk, settings);

            if (linkEncryptionChanged && receiver.IsAdvertising)
            {
                AppendLog(Strings.LogLinkEncRestart);
                await StartReceivingAsync(isStealthWake: settings.StealthAutoPause);
            }
            else if (settings.StealthAutoPause && receiver.IsAdvertising && !stealthTimer.Enabled)
            {
                stealthRemainingSeconds = Math.Clamp(settings.StealthWindowSeconds, 15, 600);
                stealthTimer.Start();
                UpdateStealthStatusText();
            }
            else if (!settings.StealthAutoPause && stealthTimer.Enabled)
            {
                stealthTimer.Stop();
                SetStatus(Strings.StatusAdvertising, Strings.StatusAlwaysOnDetail, isActive: true);
            }
        }
        catch (Exception ex)
        {
            AppendLog(Strings.LogStartFailed(ex.Message));
        }
    }

    private async Task RotatePairingKeyAsync()
    {
        var confirm = MessageBox.Show(
            this,
            Strings.RotateConfirmBody,
            Strings.RotateConfirmTitle,
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning);

        if (confirm != DialogResult.Yes) return;

        bool wasAdvertising = receiver.IsAdvertising;
        receiver.Stop();

        var next = ClipBridgeCrypto.GeneratePsk();
        try { configStore.Save(next, settings); }
        catch (Exception ex)
        {
            CryptographicOperations.ZeroMemory(next);
            AppendLog(Strings.LogSaveFailed(ex.Message));
            return;
        }
        CryptographicOperations.ZeroMemory(psk);
        psk = next;
        profile = ClipBridgeCrypto.DeriveBleProfile(psk);
        receiver.UpdatePsk(psk);
        RefreshPairingVisuals();

        AppendLog(Strings.LogKeyRotated(profile.KeyFingerprint));
        if (wasAdvertising)
        {
            await StartReceivingAsync(isStealthWake: settings.StealthAutoPause);
        }
    }

    private async Task<bool> HandleReceivedClipboardTextAsync(string text)
    {
        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var registration = closing.Token.Register(() => tcs.TrySetResult(false));
        if (!SafeUiInvoke(() =>
        {
            try
            {
                bool written = TryWriteClipboard(text);
                int byteCount = Encoding.UTF8.GetByteCount(text);
                if (written)
                {
                    if (stealthTimer.Enabled)
                    {
                        stealthRemainingSeconds = Math.Min(stealthRemainingSeconds, 20);
                    }

                    var preview = settings.MaskClipboardPreview
                        ? Strings.LogClipMasked(byteCount)
                        : Strings.LogClipPlain(byteCount, TruncatePreview(text));

                    SetStatus(Strings.StatusClipUpdated, preview, isActive: receiver.IsAdvertising);
                    AppendLog(preview);

                    if (settings.ShowBalloonNotification && !Visible)
                    {
                        trayIcon.ShowBalloonTip(
                            1500,
                            Strings.BalloonReceivedTitle,
                            Strings.BalloonReceivedBody(byteCount),
                            ToolTipIcon.Info);
                    }
                    tcs.TrySetResult(true);
                }
                else
                {
                    SetStatus(Strings.StatusClipFailed, Strings.StatusClipBusyDetail, isActive: receiver.IsAdvertising);
                    AppendLog(Strings.LogClipBusy);
                    tcs.TrySetResult(false);
                }
            }
            catch (Exception ex)
            {
                AppendLog(Strings.LogClipError(ex.Message));
                tcs.TrySetResult(false);
            }
        })) tcs.TrySetResult(false);
        return await tcs.Task.ConfigureAwait(false);
    }

    private static bool TryWriteClipboard(string text)
    {
        try
        {
            Clipboard.SetDataObject(text, copy: true, retryTimes: 8, retryDelay: 25);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string TruncatePreview(string text)
    {
        var singleLine = text.Replace("\r", " ").Replace("\n", " ");
        return singleLine.Length <= 28 ? singleLine : singleLine[..28] + "…";
    }

}
