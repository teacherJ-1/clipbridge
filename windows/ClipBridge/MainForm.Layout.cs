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
    private void InitializeLayout()
    {
        AutoScaleMode = AutoScaleMode.Dpi;
        MinimumSize = new Size(940, 680);
        Size = new Size(1000, 710);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 9.0f, FontStyle.Regular);
        BackColor = SketchbookTheme.PaperBg;
        ForeColor = SketchbookTheme.Ink;
        var outer = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(16, 12, 16, 14),
            ColumnCount = 1,
            RowCount = 2,
            BackColor = SketchbookTheme.PaperBg
        };
        outer.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        outer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        outer.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
        // Top Sketchbook Header Bar
        var headerBar = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            ColumnCount = 2,
            RowCount = 1,
            Margin = new Padding(2, 0, 2, 10),
            BackColor = SketchbookTheme.PaperBg
        };
        headerBar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        headerBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var titleStack = new FlowLayoutPanel
        {
            AutoSize = true,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false,
            Margin = new Padding(0)
        };
        headerTitleLabel.AutoSize = true;
        headerTitleLabel.Text = Strings.WindowTitle;
        headerTitleLabel.Font = new Font("Segoe UI", 14.5f, FontStyle.Bold);
        headerTitleLabel.ForeColor = SketchbookTheme.Ink;
        headerSubtitleLabel.AutoSize = true;
        headerSubtitleLabel.Font = new Font("Segoe UI", 8.8f, FontStyle.Regular);
        headerSubtitleLabel.ForeColor = SketchbookTheme.MutedInk;
        titleStack.Controls.Add(headerTitleLabel);
        titleStack.Controls.Add(headerSubtitleLabel);
        langToggleButton.AutoSize = true;
        langToggleButton.MinimumSize = new Size(76, 32);
        langToggleButton.Padding = new Padding(10, 3, 10, 3);
        langToggleButton.Anchor = AnchorStyles.Right;
        SketchbookTheme.StylePillButton(langToggleButton);
        langToggleButton.Click += (_, _) => ToggleLanguage();
        headerBar.Controls.Add(titleStack, 0, 0);
        headerBar.Controls.Add(langToggleButton, 1, 0);
        outer.Controls.Add(headerBar, 0, 0);
        // Main 2-column grid
        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 3,
            Margin = new Padding(0),
            BackColor = SketchbookTheme.PaperBg
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 58f));
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 42f));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
        // 1. Top-left: Status & Controls
        statusCard = new SketchCardPanel(Strings.CardStatus)
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Margin = new Padding(0, 0, 10, 10)
        };
        var statusStack = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            ColumnCount = 1,
            RowCount = 3,
            Padding = new Padding(2, 2, 2, 2),
            BackColor = SketchbookTheme.CardBg
        };
        statusStack.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        statusBadgeLabel.AutoSize = true;
        statusBadgeLabel.Font = new Font("Segoe UI", 11f, FontStyle.Bold);
        statusBadgeLabel.ForeColor = SketchbookTheme.AccentAmber;
        statusBadgeLabel.Margin = new Padding(0, 0, 0, 4);
        statusDetailLabel.AutoSize = true;
        statusDetailLabel.Dock = DockStyle.Fill;
        statusDetailLabel.ForeColor = SketchbookTheme.MutedInk;
        statusDetailLabel.Margin = new Padding(0, 0, 0, 10);
        var statusBtns = new FlowLayoutPanel
        {
            AutoSize = true,
            Dock = DockStyle.Fill,
            WrapContents = false,
            Margin = new Padding(0),
            BackColor = SketchbookTheme.CardBg
        };
        toggleButton.AutoSize = true;
        toggleButton.Padding = new Padding(14, 5, 14, 5);
        SketchbookTheme.StylePrimaryButton(toggleButton);
        toggleButton.Click += async (_, _) => await ToggleReceivingAsync();
        stealthWakeButton.AutoSize = true;
        stealthWakeButton.Padding = new Padding(14, 5, 14, 5);
        stealthWakeButton.Margin = new Padding(10, 3, 0, 3);
        SketchbookTheme.StyleSecondaryButton(stealthWakeButton);
        stealthWakeButton.Click += async (_, _) => await StartReceivingAsync(isStealthWake: true);
        statusBtns.Controls.AddRange([toggleButton, stealthWakeButton]);
        statusStack.Controls.Add(statusBadgeLabel, 0, 0);
        statusStack.Controls.Add(statusDetailLabel, 0, 1);
        statusStack.Controls.Add(statusBtns, 0, 2);
        statusCard.ContentPanel.Controls.Add(statusStack);
        root.Controls.Add(statusCard, 0, 0);
        // 2. Middle-left: Security Options
        securityCard = new SketchCardPanel(Strings.CardSecurity)
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Margin = new Padding(0, 0, 10, 10)
        };
        var secStack = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            ColumnCount = 1,
            RowCount = 3,
            Padding = new Padding(2, 2, 2, 2),
            BackColor = SketchbookTheme.CardBg
        };
        secStack.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        stealthCheckBox.AutoSize = true;
        stealthCheckBox.Margin = new Padding(0, 2, 0, 5);
        stealthCheckBox.Checked = settings.StealthAutoPause;
        stealthCheckBox.CheckedChanged += OnSecurityOptionChanged;
        bleEncryptionCheckBox.AutoSize = true;
        bleEncryptionCheckBox.Margin = new Padding(0, 2, 0, 5);
        bleEncryptionCheckBox.Checked = settings.RequireBleLinkEncryption;
        bleEncryptionCheckBox.CheckedChanged += OnSecurityOptionChanged;
        maskPreviewCheckBox.AutoSize = true;
        maskPreviewCheckBox.Margin = new Padding(0, 2, 0, 2);
        maskPreviewCheckBox.Checked = settings.MaskClipboardPreview;
        maskPreviewCheckBox.CheckedChanged += OnSecurityOptionChanged;
        secStack.Controls.Add(stealthCheckBox, 0, 0);
        secStack.Controls.Add(bleEncryptionCheckBox, 0, 1);
        secStack.Controls.Add(maskPreviewCheckBox, 0, 2);
        securityCard.ContentPanel.Controls.Add(secStack);
        root.Controls.Add(securityCard, 0, 1);
        // 3. Bottom-left: Security & Activity Log
        logCard = new SketchCardPanel(Strings.CardLog)
        {
            Margin = new Padding(0, 0, 10, 0)
        };
        logListBox.Dock = DockStyle.Fill;
        logListBox.BorderStyle = BorderStyle.None;
        logListBox.BackColor = SketchbookTheme.LogBg;
        logListBox.ForeColor = SketchbookTheme.Ink;
        logListBox.Font = new Font("Consolas", 8.8f);
        logCard.ContentPanel.Controls.Add(logListBox);
        root.Controls.Add(logCard, 0, 2);
        // 4. Right column: QR & Offline Pairing
        pairCard = new SketchCardPanel(Strings.CardPairing)
        {
            Margin = new Padding(4, 0, 0, 0)
        };
        var pairLayout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 6,
            Padding = new Padding(4, 2, 4, 2),
            BackColor = SketchbookTheme.CardBg
        };
        pairLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        pairLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 210));
        pairLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        pairLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        pairLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        pairLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        pairLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
        qrPictureBox.Size = new Size(200, 200);
        qrPictureBox.Anchor = AnchorStyles.None;
        qrPictureBox.SizeMode = PictureBoxSizeMode.Zoom;
        qrPictureBox.BackColor = Color.White;
        qrPictureBox.BorderStyle = BorderStyle.FixedSingle;
        qrHintLabel.AutoSize = true;
        qrHintLabel.Dock = DockStyle.Fill;
        qrHintLabel.ForeColor = SketchbookTheme.MutedInk;
        qrHintLabel.Margin = new Padding(0, 6, 0, 6);
        fingerprintLabel.AutoSize = true;
        fingerprintLabel.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
        fingerprintLabel.ForeColor = SketchbookTheme.AccentTeal;
        fingerprintLabel.Margin = new Padding(0, 2, 0, 6);
        pairingCodeBox.Dock = DockStyle.Fill;
        pairingCodeBox.ReadOnly = true;
        pairingCodeBox.BackColor = SketchbookTheme.PaperBg;
        pairingCodeBox.ForeColor = SketchbookTheme.Ink;
        pairingCodeBox.Font = new Font("Consolas", 9f);
        pairingCodeBox.Margin = new Padding(0, 0, 0, 8);
        var pairBtns = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Height = 38,
            ColumnCount = 2,
            RowCount = 1,
            Margin = new Padding(0, 0, 0, 8),
            BackColor = SketchbookTheme.CardBg
        };
        pairBtns.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f));
        pairBtns.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50f));
        pairBtns.RowStyles.Add(new RowStyle(SizeType.Absolute, 36));
        copyCodeButton.Dock = DockStyle.Fill;
        copyCodeButton.Height = 32;
        copyCodeButton.Margin = new Padding(0, 0, 5, 0);
        SketchbookTheme.StyleSecondaryButton(copyCodeButton);
        copyCodeButton.Click += (_, _) =>
        {
            AppendLog(TryWriteClipboard(ClipBridgeCrypto.FormatPairingCode(psk))
                ? Strings.LogCopiedCode : Strings.LogClipBusy);
        };
        rotateKeyButton.Dock = DockStyle.Fill;
        rotateKeyButton.Height = 32;
        rotateKeyButton.Margin = new Padding(5, 0, 0, 0);
        SketchbookTheme.StyleSecondaryButton(rotateKeyButton);
        rotateKeyButton.Click += async (_, _) => await RotatePairingKeyAsync();
        pairBtns.Controls.Add(copyCodeButton, 0, 0);
        pairBtns.Controls.Add(rotateKeyButton, 1, 0);
        protoInfoLabel.AutoSize = true;
        protoInfoLabel.Dock = DockStyle.Fill;
        protoInfoLabel.ForeColor = SketchbookTheme.MutedInk;
        protoInfoLabel.Font = new Font("Segoe UI", 8.5f);
        protoInfoLabel.Margin = new Padding(0, 4, 0, 0);
        pairLayout.Controls.Add(qrPictureBox, 0, 0);
        pairLayout.Controls.Add(qrHintLabel, 0, 1);
        pairLayout.Controls.Add(fingerprintLabel, 0, 2);
        pairLayout.Controls.Add(pairingCodeBox, 0, 3);
        pairLayout.Controls.Add(pairBtns, 0, 4);
        pairLayout.Controls.Add(protoInfoLabel, 0, 5);
        pairCard.ContentPanel.Controls.Add(pairLayout);
        root.Controls.Add(pairCard, 1, 0);
        root.SetRowSpan(pairCard, 3);
        outer.Controls.Add(root, 0, 1);
        Controls.Add(outer);
    }

    private void InitializeTray()
    {
        UpdateTrayIcon(active: false);
        trayIcon.Visible = true;
        trayIcon.DoubleClick += (_, _) => RestoreWindow();
        var menu = new ContextMenuStrip();
        trayShowItem = new ToolStripMenuItem(Strings.TrayShow, null, (_, _) => RestoreWindow());
        trayWakeItem = new ToolStripMenuItem(Strings.TrayWake, null, async (_, _) => await StartReceivingAsync(isStealthWake: true));
        trayStopItem = new ToolStripMenuItem(Strings.TrayStop, null, (_, _) => StopReceiving(Strings.LogStoppedTray));
        trayLangItem = new ToolStripMenuItem(Strings.TrayLang, null, (_, _) => ToggleLanguage());
        trayExitItem = new ToolStripMenuItem(Strings.TrayExit, null, (_, _) =>
        {
            allowActualExit = true;
            Close();
        });
        menu.Items.Add(trayShowItem);
        menu.Items.Add(trayWakeItem);
        menu.Items.Add(trayStopItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(trayLangItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(trayExitItem);
        trayIcon.ContextMenuStrip = menu;
    }

    private void UpdateTrayIcon(bool active)
    {
        var next = SketchbookTheme.CreateTrayIcon(active);
        trayIcon.Icon = next;
        Icon = next;
        currentTrayIcon?.Dispose();
        currentTrayIcon = next;
    }

    private void RefreshPairingVisuals()
    {
        fingerprintLabel.Text = Strings.Fingerprint(profile.KeyFingerprint);
        pairingCodeBox.Text = ClipBridgeCrypto.FormatPairingCode(psk);
        var uri = ClipBridgeCrypto.FormatPairingUri(psk);
        var oldImage = qrPictureBox.Image;
        qrPictureBox.Image = QrCodeGenerator.RenderBitmap(uri, pixelsPerModule: 6, quietZoneModules: 4);
        oldImage?.Dispose();
    }

}
