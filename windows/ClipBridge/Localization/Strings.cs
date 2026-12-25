namespace ClipBridge.Localization;

public static partial class Strings
{
    private static readonly string AppVersion = typeof(Strings).Assembly.GetName().Version is { } version ? $"{version.Major}.{version.Minor}.{version.Build}" : "1.0.0";
    public static string CurrentLanguage { get; private set; } = "en";

    public static bool IsChinese => CurrentLanguage == "zh";

    public static string NormalizeLanguage(string? lang)
    {
        if (!string.IsNullOrWhiteSpace(lang) &&
            lang.Trim().StartsWith("zh", StringComparison.OrdinalIgnoreCase))
        {
            return "zh";
        }
        return "en";
    }

    public static void SetLanguage(string? lang)
    {
        CurrentLanguage = NormalizeLanguage(lang);
    }

    public static string ToggleLanguage()
    {
        CurrentLanguage = IsChinese ? "en" : "zh";
        return CurrentLanguage;
    }

    public static string T(string en, string zh) => IsChinese ? zh : en;

    public static string WindowTitle => T(
        $"ClipBridge v{AppVersion} · Offline Encrypted BLE Clipboard",
        $"ClipBridge v{AppVersion} · 离线蓝牙加密剪贴板");

    public static string HeaderSubtitle => T(
        "Offline BLE Clipboard · CBv2 (P-256 + AES-256-GCM)",
        "离线蓝牙加密剪贴板 · CBv2（P-256 + AES-256-GCM）");

    public static string LangToggleLabel => IsChinese ? "EN" : "中文";

    public static string CardStatus => T("Receiver Status", "接收状态");
    public static string CardSecurity => T("Anti-Probing & Security Policy", "防探测与防劫持策略");
    public static string CardLog => T("Security & Transfer Log", "安全与传输日志");
    public static string CardPairing => T("Offline Pairing (Anti-Spoof / Anti-Probe)", "离线配对（防伪造 / 防探测）");

    public static string StatusNotStarted => T("Not Advertising", "尚未开始广播");
    public static string StatusNotStartedDetail => T(
        "Click \"Start Receiving\" and connect from your paired phone (iPhone / Android).",
        "点“开始接收”后，使用已配对的手机（iPhone / Android）连接发送。");

    public static string StatusStealthIdle => T("Stealth Mode (On-Demand)", "已隐身（按需广播）");
    public static string StatusStealthIdleDetail => T(
        "BLE advertising is paused. Click \"Wake 60s\" whenever you want to receive a clip.",
        "当前未对外发送 BLE 广播。点击“唤醒广播 60 秒”接收剪贴板。");

    public static string StatusAdvertising => T("Advertising · Waiting for Phone", "正在广播 · 等待手机连接");
    public static string StatusAdvertisingDetail => T(
        "Private BLE service is live. Only devices holding your pairing key can authenticate.",
        "私密 BLE 服务已开启，仅接受持有相同配对密钥的手机（iPhone / Android）。");
    public static string StatusAlwaysOnDetail => T(
        "Switched to continuous BLE advertising mode.",
        "已切换为常驻广播模式。");
    public static string StatusReadyDetail => T(
        "End-to-end encryption ready (P-256 ECDH + AES-256-GCM).",
        "端到端加密已就绪（P-256 + AES-256-GCM）。");

    public static string StatusStealthActive(int sec) => T(
        $"Stealth Window Active ({sec}s left)",
        $"隐身窗口广播中（剩余 {sec}s）");
    public static string StatusStealthActiveDetail => T(
        "BLE advertising will stop automatically when the countdown ends.",
        "倒计时结束后将自动停止广播以防探测。");

    public static string StatusStartFailed => T("Failed to Start", "启动失败");
    public static string StatusHidden => T("Stealth (Advertising Stopped)", "已隐身（未广播）");
    public static string StatusClipUpdated => T("Windows Clipboard Updated", "已更新 Windows 剪贴板");
    public static string StatusClipFailed => T("Clipboard Write Failed", "写入剪贴板失败");
    public static string StatusClipBusyDetail => T(
        "Clipboard is locked by another application. Please retry.",
        "剪贴板被其他程序持续占用，请重试。");

    public static string BtnStart => T("Start Receiving", "开始接收");
    public static string BtnStop => T("Stop Advertising", "停止广播");
    public static string BtnStealthWake => T("Wake 60s", "唤醒广播 60 秒");
    public static string BtnCopyCode => T("Copy Code", "复制配对码");
    public static string BtnRotateKey => T("Rotate Key", "重置密钥");

    public static string ChkStealth => T(
        "Stealth on-demand mode (auto-stop BLE after 60s idle)",
        "隐身按需模式（无操作 60 秒自动停止 BLE 广播）");
    public static string ChkBleEncryption => T(
        "Require OS-level BLE link encryption (dual-layer)",
        "同时启用系统级 BLE 配对加密（双层加密）");
    public static string ChkMaskPreview => T(
        "Privacy mode: mask logs & exclude from Win+V / Cloud Clipboard",
        "防窥模式：隐藏日志正文，且不写入 Win+V 历史与云剪贴板");

    public static string QrHint => T(
        "Scan with ClipBridge (iPhone / Android) or paste the code. BLE UUIDs are derived offline from this key.",
        "用手机端 ClipBridge（iPhone / Android）扫码或输入配对码，蓝牙 UUID 由密钥离线派生。");

    public static string Fingerprint(string fp) => T($"Key Fingerprint: {fp}", $"安全指纹：{fp}");

    public static string ProtoBullets => T(
        "• Mutual Auth: P-256 ECDH + HMAC-SHA256\n• E2E Encryption: AES-256-GCM (Forward Secrecy)\n• Anti-Replay + 60s lockout on probing\n• Up to 64 KiB UTF-8 text per transfer",
        "• 双向认证：P-256 ECDH + HMAC-SHA256\n• 端到端加密：AES-256-GCM（前向保密）\n• 防重放 + 连续探测自动封锁 60 秒\n• 单次最大 64 KiB UTF-8 文本");

    public static string TrayTooltip => T(
        $"ClipBridge v{AppVersion} (Offline BLE Clipboard)",
        $"ClipBridge v{AppVersion}（离线蓝牙加密剪贴板）");
    public static string TrayShow => T("Show Window", "显示主窗口");
    public static string TrayWake => T("Wake Advertising 60s (Stealth)", "唤醒广播 60 秒（隐身接收）");
    public static string TrayStop => T("Stop Advertising (Go Stealth)", "停止广播（立即隐身）");
    public static string TrayLang => T("Switch to 中文", "Switch to English");
    public static string TrayExit => T("Exit ClipBridge", "退出 ClipBridge");

    public static string BalloonMinimizedTitle => T("ClipBridge Running in Background", "ClipBridge 仍在后台运行");
    public static string BalloonMinimizedBody => T(
        "Minimized to system tray. Right-click the tray icon to wake, hide, or exit.",
        "已最小化到系统托盘。右键托盘图标可快速隐身或退出。");
    public static string BalloonReceivedTitle => T("ClipBridge Received Clipboard", "ClipBridge 已收到剪贴板");
    public static string BalloonReceivedBody(int bytes) => T(
        $"Securely wrote {bytes} bytes to clipboard. Ready to paste.",
        $"已安全写入 {bytes} 字节，可直接粘贴。");

    public static string RotateConfirmTitle => T("Confirm Key Rotation", "确认重置配对密钥");
    public static string RotateConfirmBody => T(
        "Rotating the key generates a new pairing code and private BLE UUIDs. Previously paired phones (iPhone / Android) will stop working until re-paired.\n\nProceed?",
        "重置密钥将生成全新的配对码和私密蓝牙 UUID，原有已配对的手机（iPhone / Android）将立刻失效并需重新扫码配对。\n\n确定要重置吗？");

    public static string LogFirstRun => T(
        "First launch: generated 128-bit offline PSK (protected with DPAPI) and private BLE UUIDs.",
        "首次启动：已生成专属 128-bit 离线配对密钥（DPAPI 加密保存）及私密 BLE UUID。");
    public static string LogLoadedKey(string fp) => T(
        $"Loaded local pairing key (fingerprint {fp}).",
        $"已加载本地配对密钥（指纹 {fp}）。");
    public static string LogCopiedCode => T(
        "Copied offline pairing code (excluded from clipboard history; auto-clears in 60s).",
        "已复制离线配对码（已排除剪贴板历史与云同步，60 秒后自动清空）。");
    public static string LogStoppedManual => T(
        "Stopped BLE advertising (stealth mode active).",
        "已停止 BLE 广播（当前处于隐身状态）。");
    public static string LogStoppedTray => T(
        "Entered stealth mode manually; BLE advertising stopped.",
        "已手动进入隐身模式，不对外广播 BLE。");
    public static string LogStealthExpired => T(
        "Stealth countdown finished; BLE advertising stopped automatically.",
        "隐身倒计时结束，已自动停止 BLE 广播。");
    public static string LogLinkEncRestart => T(
        "OS-level BLE encryption policy changed; restarting advertising...",
        "系统级 BLE 加密策略已修改，正在重启广播生效...");
    public static string LogKeyRotated(string fp) => T(
        $"Rotated pairing key and private BLE UUIDs (new fingerprint {fp}).",
        $"已重置配对密钥与蓝牙服务 UUID（新指纹 {fp}）。");
    public static string LogStartFailed(string msg) => T($"Start failed: {msg}", $"启动失败：{msg}");
    public static string LogClipMasked(int bytes) => T(
        $"Wrote to clipboard ({bytes} bytes, preview masked)",
        $"已安全写入剪贴板（{bytes} 字节，防窥隐藏正文）");
    public static string LogClipPlain(int bytes, string preview) => T(
        $"Wrote to clipboard ({bytes} bytes): {preview}",
        $"已写入剪贴板（{bytes} 字节）：{preview}");
    public static string LogClipBusy => T(
        "Decrypted payload successfully, but Windows clipboard was busy.",
        "收到密文并解密成功，但 Windows 剪贴板被占用无法写入。");
    public static string LogClipError(string msg) => T(
        $"Clipboard write error: {msg}",
        $"写入剪贴板异常：{msg}");

    public static string LogSaveFailed(string reason) =>
        IsChinese ? $"保存设置失败：{reason}" : $"Failed to save settings: {reason}";
}
