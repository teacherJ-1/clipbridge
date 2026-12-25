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
    private readonly ConfigStore configStore = new();
    private byte[] psk;
    private AppSettings settings;
    private DerivedBleProfile profile;
    private readonly BleReceiverService receiver;

    private readonly Label headerTitleLabel = new();
    private readonly Label headerSubtitleLabel = new();
    private readonly Button langToggleButton = new();

    private SketchCardPanel statusCard = null!;
    private SketchCardPanel securityCard = null!;
    private SketchCardPanel logCard = null!;
    private SketchCardPanel pairCard = null!;

    private readonly Label statusBadgeLabel = new();
    private readonly Label statusDetailLabel = new();
    private readonly Button toggleButton = new();
    private readonly Button stealthWakeButton = new();
    private readonly PictureBox qrPictureBox = new();
    private readonly Label qrHintLabel = new();
    private readonly Label fingerprintLabel = new();
    private readonly TextBox pairingCodeBox = new();
    private readonly Button copyCodeButton = new();
    private readonly Button rotateKeyButton = new();
    private readonly Label protoInfoLabel = new();
    private readonly CheckBox stealthCheckBox = new();
    private readonly CheckBox bleEncryptionCheckBox = new();
    private readonly CheckBox maskPreviewCheckBox = new();
    private readonly ListBox logListBox = new();
    private readonly NotifyIcon trayIcon = new();
    private readonly System.Windows.Forms.Timer stealthTimer = new();
    private readonly System.Windows.Forms.Timer clipboardClearTimer = new();

    private ToolStripMenuItem? trayShowItem;
    private ToolStripMenuItem? trayWakeItem;
    private ToolStripMenuItem? trayStopItem;
    private ToolStripMenuItem? trayLangItem;
    private ToolStripMenuItem? trayExitItem;

    private Icon? currentTrayIcon;
    private int stealthRemainingSeconds;
    private uint? copiedCodeClipboardSequence;
    private bool allowActualExit;
    private bool isInitializingControls = true;

    public MainForm()
    {
        (psk, settings, var newlyGenerated) = configStore.LoadOrCreate();
        Strings.SetLanguage(settings.Language);
        profile = ClipBridgeCrypto.DeriveBleProfile(psk);
        receiver = new BleReceiverService(psk, HandleReceivedClipboardTextAsync);
        receiver.StatusChanged += OnReceiverStatusChanged;
        receiver.SecurityLog += OnSecurityLog;
        receiver.SubscribedClientCountChanged += OnSubscribedClientsChanged;

        InitializeLayout();
        InitializeTray();
        ApplyLanguage();
        RefreshPairingVisuals();

        stealthTimer.Interval = 1000;
        stealthTimer.Tick += OnStealthTimerTick;
        clipboardClearTimer.Interval = 60_000;
        clipboardClearTimer.Tick += OnClipboardClearTimerTick;

        if (newlyGenerated)
        {
            AppendLog(Strings.LogFirstRun);
        }
        else
        {
            AppendLog(Strings.LogLoadedKey(profile.KeyFingerprint));
        }

        isInitializingControls = false;

        Shown += OnShownStartReceiver;
    }

    private async void OnShownStartReceiver(object? sender, EventArgs e)
    {
        if (settings.AutoStartAdvertising && !settings.StealthAutoPause)
        {
            await StartReceivingAsync(isStealthWake: false);
        }
        else if (settings.StealthAutoPause)
        {
            SetStatus(Strings.StatusStealthIdle, Strings.StatusStealthIdleDetail, isActive: false);
        }
    }

    private void ToggleLanguage()
    {
        settings.Language = Strings.ToggleLanguage();
        configStore.Save(psk, settings);
        ApplyLanguage();
    }

    private void ApplyLanguage()
    {
        Text = Strings.WindowTitle;
        headerSubtitleLabel.Text = Strings.HeaderSubtitle;
        langToggleButton.Text = Strings.LangToggleLabel;

        statusCard.CardTitle = Strings.CardStatus;
        securityCard.CardTitle = Strings.CardSecurity;
        logCard.CardTitle = Strings.CardLog;
        pairCard.CardTitle = Strings.CardPairing;

        toggleButton.Text = receiver.IsAdvertising ? Strings.BtnStop : Strings.BtnStart;
        stealthWakeButton.Text = Strings.BtnStealthWake;
        copyCodeButton.Text = Strings.BtnCopyCode;
        rotateKeyButton.Text = Strings.BtnRotateKey;

        stealthCheckBox.Text = Strings.ChkStealth;
        bleEncryptionCheckBox.Text = Strings.ChkBleEncryption;
        maskPreviewCheckBox.Text = Strings.ChkMaskPreview;

        qrHintLabel.Text = Strings.QrHint;
        fingerprintLabel.Text = Strings.Fingerprint(profile.KeyFingerprint);
        protoInfoLabel.Text = Strings.ProtoBullets;

        trayIcon.Text = Strings.TrayTooltip;
        if (trayShowItem is not null) trayShowItem.Text = Strings.TrayShow;
        if (trayWakeItem is not null) trayWakeItem.Text = Strings.TrayWake;
        if (trayStopItem is not null) trayStopItem.Text = Strings.TrayStop;
        if (trayLangItem is not null) trayLangItem.Text = Strings.TrayLang;
        if (trayExitItem is not null) trayExitItem.Text = Strings.TrayExit;

        if (stealthTimer.Enabled && receiver.IsAdvertising)
        {
            UpdateStealthStatusText();
        }
        else if (receiver.IsAdvertising)
        {
            SetStatus(Strings.StatusAdvertising, Strings.StatusAdvertisingDetail, isActive: true);
        }
        else if (settings.StealthAutoPause)
        {
            SetStatus(Strings.StatusStealthIdle, Strings.StatusStealthIdleDetail, isActive: false);
        }
        else
        {
            SetStatus(Strings.StatusNotStarted, Strings.StatusNotStartedDetail, isActive: false);
        }
    }

    private void RestoreWindow()
    {
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!allowActualExit && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            trayIcon.ShowBalloonTip(
                2000,
                Strings.BalloonMinimizedTitle,
                Strings.BalloonMinimizedBody,
                ToolTipIcon.Info);
            return;
        }

        base.OnFormClosing(e);
        if (!e.Cancel) ReleaseResources();
    }

    private bool released;
    private readonly CancellationTokenSource closing = new();

    protected override void Dispose(bool disposing)
    {
        if (disposing) ReleaseResources();
        base.Dispose(disposing);
    }

    private void ReleaseResources()
    {
        if (released) return;
        released = true;
        closing.Cancel();
        stealthTimer.Tick -= OnStealthTimerTick;
        stealthTimer.Dispose();
        clipboardClearTimer.Tick -= OnClipboardClearTimerTick;
        clipboardClearTimer.Stop();
        clipboardClearTimer.Dispose();
        if (copiedCodeClipboardSequence is uint seq)
        {
            ClipboardHelper.TryClearIfUnchanged(IsHandleCreated ? Handle : IntPtr.Zero, seq);
            copiedCodeClipboardSequence = null;
        }
        Shown -= OnShownStartReceiver;
        receiver.StatusChanged -= OnReceiverStatusChanged;
        receiver.SecurityLog -= OnSecurityLog;
        receiver.SubscribedClientCountChanged -= OnSubscribedClientsChanged;
        qrPictureBox.Image?.Dispose();
        qrPictureBox.Image = null;
        CryptographicOperations.ZeroMemory(psk);
        receiver.Dispose();
        trayIcon.Visible = false;
        trayIcon.ContextMenuStrip?.Dispose();
        trayIcon.Dispose();
        currentTrayIcon?.Dispose();
        closing.Dispose();
    }

    private bool SafeUiInvoke(Action action)
    {
        if (released || !( !IsDisposed && !Disposing && IsHandleCreated)) return false;
        try { BeginInvoke(action); return true; }
        catch (ObjectDisposedException) { return false; }
        catch (InvalidOperationException) { return false; }
    }

    private void OnReceiverStatusChanged(string text, bool isActive)
    {
        SafeUiInvoke(() =>
        {
            UpdateTrayIcon(isActive);
            if (!stealthTimer.Enabled || !isActive)
            {
                SetStatus(text, isActive ? Strings.StatusReadyDetail : statusDetailLabel.Text, isActive);
            }
            toggleButton.Text = isActive ? Strings.BtnStop : Strings.BtnStart;
        });
    }

    private void OnSubscribedClientsChanged(int count)
    {
        SafeUiInvoke(() =>
        {
            if (count > 0 && stealthTimer.Enabled)
            {
                stealthRemainingSeconds = Math.Max(stealthRemainingSeconds, 30);
            }
        });
    }

    private void OnSecurityLog(string message)
    {
        SafeUiInvoke(() => AppendLog(message));
    }

    private void SetStatus(string badge, string detail, bool isActive)
    {
        statusBadgeLabel.Text = badge;
        statusBadgeLabel.ForeColor = isActive ? SketchbookTheme.AccentGreen : SketchbookTheme.AccentAmber;
        statusDetailLabel.Text = detail;
    }

    private void AppendLog(string message)
    {
        var line = $"[{DateTime.Now:HH:mm:ss}] {message}";
        logListBox.Items.Insert(0, line);
        while (logListBox.Items.Count > 100)
        {
            logListBox.Items.RemoveAt(logListBox.Items.Count - 1);
        }
    }
}
