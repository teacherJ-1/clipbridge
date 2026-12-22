namespace ClipBridge.Localization;

public static partial class Strings
{
    public static string NoAdapter =>
        IsChinese ? "未检测到蓝牙适配器。" : "No Bluetooth adapter detected.";

    public static string NoLowEnergy =>
        IsChinese ? "当前蓝牙适配器不支持低功耗蓝牙 (BLE)。" : "This adapter does not support Bluetooth Low Energy (BLE).";

    public static string NoPeripheral =>
        IsChinese ? "当前蓝牙适配器/驱动不支持 BLE 外设广播角色 (Peripheral Role)。" : "This adapter or driver does not support BLE peripheral advertising.";

    public static string RadioDisabled =>
        IsChinese ? "蓝牙已关闭，请先在 Windows 设置中打开蓝牙。" : "Turn on Bluetooth in Windows Settings.";

    public static string RadioReady =>
        IsChinese ? "蓝牙硬件支持 BLE 外设广播，已就绪。" : "Bluetooth is ready for BLE peripheral advertising.";

    public static string AlreadyRunning =>
        IsChinese ? "ClipBridge 已经在运行中（请查看右下角系统托盘图标）。" : "ClipBridge is already running. Check the system tray.";

    public static string ServiceError(object error) =>
        IsChinese ? $"无法创建 BLE 服务：{error}" : $"Could not create the BLE service: {error}";

    public static string WriteError(object error) =>
        IsChinese ? $"无法创建写入特征：{error}" : $"Could not create the write characteristic: {error}";

    public static string NotifyError(object error) =>
        IsChinese ? $"无法创建通知特征：{error}" : $"Could not create the notification characteristic: {error}";

    public static string ServiceStarted(string fingerprint) =>
        IsChinese ? $"BLE 隐私服务已启动（密钥指纹 {fingerprint}，应用层 P-256 + AES-256-GCM 强制加密）。" : $"Private BLE service started (key fingerprint {fingerprint}, P-256 and AES-256-GCM required).";

    public static string WaitingForPhone =>
        IsChinese ? "等待已配对手机连接" : "Waiting for a paired phone";

    public static string AdvertisingForPhone =>
        IsChinese ? "广播中 · 等待已配对手机连接" : "Advertising · Waiting for a paired phone";

    public static string HiddenRadio =>
        IsChinese ? "已隐身（未广播）" : "Hidden (not advertising)";

    public static string AdvertisingError(object error) =>
        IsChinese ? $"BLE 广播异常中断：{error}" : $"BLE advertising stopped unexpectedly: {error}";

    public static string AdvertisingStopped(object error) =>
        IsChinese ? $"广播中断：{error}" : $"Advertising interrupted: {error}";

    public static string PhoneDisconnected =>
        IsChinese ? "手机已断开 BLE 通道，会话密钥已销毁。" : "Phone disconnected from BLE. Session keys cleared.";

    public static string MutualAuthSuccess =>
        IsChinese ? "双向认证成功（P-256 ECDH + AES-256-GCM 安全会话已建立）。" : "Mutual authentication succeeded. Secure P-256 ECDH and AES-256-GCM session established.";

    public static string ReadyToReceive =>
        IsChinese ? "已通过安全认证 · 等待发送剪贴板" : "Authenticated · Waiting for clipboard data";

    public static string RequestError(string reason) =>
        IsChinese ? $"处理 BLE 请求异常：{reason}" : $"Failed to process BLE request: {reason}";

    public static string NotifyInterrupted(object status) =>
        IsChinese ? $"通知分片发送中断（{status}），停止剩余分片传输。" : $"Notification interrupted ({status}). Remaining chunks cancelled.";

    public static string PskSize(int length) =>
        IsChinese ? $"PSK 必须为 {length} 字节。" : $"PSK must be {length} bytes.";

    public static string DeviceBlocked(string id) =>
        IsChinese ? $"已拦截来自受限设备 [{id}] 的探测请求（冷却中）。" : $"Blocked request from [{id}] during cooldown.";

    public static string ChunkLockout(string id, string? error) =>
        IsChinese ? $"检测到异常分片探测 [{id}]，已临时封锁 60 秒（{error}）。" : $"Blocked [{id}] for 60 seconds after repeated invalid chunks ({error}).";

    public static string RejectedChunk(string id, string? error) =>
        IsChinese ? $"拒绝来自 [{id}] 的无效分片：{error}" : $"Rejected invalid chunk from [{id}]: {error}";

    public static string EmptyMessage(string id) =>
        IsChinese ? $"拦截无效空消息 [{id}]。" : $"Blocked empty message from [{id}].";

    public static string BadHandshake(string id) =>
        IsChinese ? $"拦截格式不匹配的握手探测 [{id}]。" : $"Blocked malformed handshake from [{id}].";

    public static string BadPoint(string id) =>
        IsChinese ? $"拦截非法 P-256 握手公钥 [{id}]。" : $"Blocked invalid P-256 public key from [{id}].";

    public static string BadFinish(string id) =>
        IsChinese ? $"拦截无效或超时的认证完成消息 [{id}]。" : $"Blocked invalid or expired authentication response from [{id}].";

    public static string AuthLockout(string id) =>
        IsChinese ? $"检测到未授权设备多次冒充握手 [{id}]，已临时封锁 60 秒！" : $"Blocked [{id}] for 60 seconds after repeated authentication failures.";

    public static string BadPairingKey(string id) =>
        IsChinese ? $"拒绝未授权设备 [{id}]：配对密钥校验失败。" : $"Rejected [{id}]: pairing key verification failed.";

    public static string UnauthorizedWrite(string id) =>
        IsChinese ? $"拦截未认证设备的剪贴板写入尝试 [{id}]。" : $"Blocked unauthenticated clipboard write from [{id}].";

    public static string ExpiredSession(string id) =>
        IsChinese ? $"设备 [{id}] 会话已超时，需要重新握手认证。" : $"Session expired for [{id}]. Authenticate again.";

    public static string ReplayBlocked(string id, ulong sequence, ulong last) =>
        IsChinese ? $"拦截剪贴板重放攻击 [{id}]（seq={sequence} <= {last}）。" : $"Blocked clipboard replay from [{id}] (seq={sequence} <= {last}).";

    public static string UnsupportedPayload(object type) =>
        IsChinese ? $"忽略不支持的载荷类型：{type}" : $"Ignored unsupported payload type: {type}";

    public static string BadCiphertext(string id) =>
        IsChinese ? $"拦截被篡改或密钥不匹配的密文 [{id}]。" : $"Blocked modified ciphertext or mismatched key from [{id}].";

    public static string UnknownMessage(byte type, string id) =>
        IsChinese ? $"拦截未知协议消息 0x{type:X2} [{id}]。" : $"Blocked unknown protocol message 0x{type:X2} from [{id}].";

    public static string DeviceCapacity => IsChinese ? "设备数量已达上限，请稍后重试。" : "Device capacity is full; retry later.";

    public static string KeyExportFailed =>
        IsChinese ? "无法导出 P-256 公钥。" : "Could not export the P-256 public key.";

    public static string BadPeerKey =>
        IsChinese ? "对端 P-256 公钥格式无效。" : "Invalid peer P-256 public key format.";

    public static string ClipboardLimit(int limit) =>
        IsChinese ? $"内容超过 {limit} KiB 上限。" : $"Content exceeds the {limit} KiB limit.";

    public static string ShortFrame =>
        IsChinese ? "加密数据帧长度不足。" : "Encrypted frame is too short.";

    public static string WrongMessageType =>
        IsChinese ? "消息类型不匹配。" : "Message type mismatch.";

    public static string CiphertextLimit =>
        IsChinese ? "密文超出最大长度限制。" : "Ciphertext exceeds the maximum length.";

    public static string CoordinateLength =>
        IsChinese ? "P-256 坐标长度异常。" : "Invalid P-256 coordinate length.";

    public static string EmptyCode =>
        IsChinese ? "配对码不能为空。" : "Pairing code cannot be empty.";

    public static string InvalidSymbol(char symbol) =>
        IsChinese ? $"配对码包含无效字符：{symbol}" : $"Invalid pairing code character: {symbol}";

    public static string PairingLength(int expected, int actual) =>
        IsChinese ? $"配对密钥长度不正确（应为 {expected} 字节，实际 {actual} 字节）。" : $"Invalid pairing key length (expected {expected} bytes, got {actual}).";

    public static string InvalidBase32 => IsChinese ? "Base32 长度无效或末尾填充位不为零。" : "Invalid Base32 length or non-zero trailing bits.";

    public static string EmptyPayload =>
        IsChinese ? "消息负载不能为空。" : "Message payload cannot be empty.";

    public static string ChunkLimit =>
        IsChinese ? "消息分片数量超出上限。" : "Too many chunks in the message.";

    public static string ShortChunk =>
        IsChinese ? "分片长度不足。" : "Chunk is too short.";

    public static string BadIndex =>
        IsChinese ? "分片编号无效。" : "Invalid chunk index.";

    public static string ChunkOrder =>
        IsChinese ? "分片顺序错乱。" : "Chunks arrived out of order.";

    public static string MessageLimit =>
        IsChinese ? "消息超出最大长度限制。" : "Message exceeds the maximum length.";

    public static string QrLimit =>
        IsChinese ? "QR 内容过长（最大支持 62 字节）。" : "QR content exceeds the 62-byte limit.";
}
