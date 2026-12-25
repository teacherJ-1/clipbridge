import CoreBluetooth
import CryptoKit
import Foundation
import UIKit

struct ClipDevice: Identifiable {
    let id: UUID
    let name: String
    var rssi: Int = 0
}

enum SecurityConnectionState: Equatable {
    case unpaired
    case disconnected
    case scanning
    case connecting
    case authenticating
    case authenticated
    case securityBlocked(String)
}

@MainActor
final class ClipBridgeViewModel: NSObject, ObservableObject {
    @Published var devices: [ClipDevice] = []
    @Published var status = AppStrings.t("Initializing Bluetooth", "正在初始化蓝牙")
    @Published var detail = ""
    @Published var connectedDeviceID: UUID?
    @Published var isBluetoothReady = false
    @Published var isSending = false
    @Published var sendProgress: Double = 0
    @Published var securityState: SecurityConnectionState = .unpaired
    @Published var keyFingerprint: String?
    @Published var negotiatedChunkBytes: Int = 20

    var isPaired: Bool { psk != nil }

    var canSend: Bool {
        securityState == .authenticated &&
        connectedPeripheral != nil &&
        writeCharacteristic != nil &&
        session?.phase == .authenticated &&
        !isSending
    }

    let lastPeripheralDefaultsKey = "ClipBridge.LastPeripheralUUID"
    var psk: Data?
    var bleProfile: DerivedBleProfile?
    var central: CBCentralManager!
    var peripherals: [UUID: CBPeripheral] = [:]
    var connectedPeripheral: CBPeripheral?
    var writeCharacteristic: CBCharacteristic?
    var notifyCharacteristic: CBCharacteristic?

    // Handshake & Session State
    var session: ClientSession?
    var writeInFlight = false
    var ackTimeoutTask: Task<Void, Never>?
    var scanTimeoutTask: Task<Void, Never>?
    var connectingPeripheralID: UUID?
    var isAutoReconnectingCachedPeripheral = false

    // Framing State
    var pendingWriteChunks: [Data] = []
    var totalWriteChunksForCurrentTransfer: Int = 0
    var nextMessageID: UInt16 = 1
    let notifyReassembler = ChunkReassembler()
    var isAwaitingHandshakeAck = false

    override init() {
        super.init()
        if let savedPsk = KeychainStore.loadPsk() {
            applyPsk(savedPsk, persist: false)
        } else {
            securityState = .unpaired
            status = AppStrings.t("Pair with a computer to begin.", "请先与电脑配对。")
        }
        central = CBCentralManager(delegate: self, queue: .main)
    }

    func pair(using rawInput: String) -> String? {
        do {
            let parsed = try ClipBridgeCrypto.parsePairingInput(rawInput)
            guard persistPsk(parsed) else { return detail }
            disconnectCurrent()
            UserDefaults.standard.removeObject(forKey: lastPeripheralDefaultsKey)
            applyPsk(parsed, persist: false)
            detail = AppStrings.t("Paired successfully.", "配对成功。")
            if isBluetoothReady {
                scan(autoReconnect: true)
            }
            return nil
        } catch {
            return error.localizedDescription
        }
    }

    func unpair() {
        disconnectCurrent()
        KeychainStore.deletePsk()
        UserDefaults.standard.removeObject(forKey: lastPeripheralDefaultsKey)
        psk = nil
        bleProfile = nil
        keyFingerprint = nil
        devices = []
        peripherals = [:]
        securityState = .unpaired
        status = AppStrings.t("Unpaired", "已解除配对")
        detail = AppStrings.t("Scan the new QR code on your computer to pair again.", "请扫描电脑上的新二维码重新配对。")
    }

    func scan(autoReconnect: Bool = false) {
        guard connectingPeripheralID == nil else { return }
        guard let profile = bleProfile else {
            securityState = .unpaired
            status = AppStrings.t("Scan the computer QR code to pair first.", "请先扫描电脑二维码完成配对。")
            return
        }
        guard central.state == .poweredOn else {
            status = AppStrings.t("Turn on Bluetooth and try again.", "请开启蓝牙后重试。")
            return
        }

        // Keep currently connected device visible instead of wiping it
        if let connected = connectedPeripheral {
            let existingName = devices.first(where: { $0.id == connected.identifier })?.name ?? connected.name ?? AppStrings.t("Connected computer", "已连接的电脑")
            devices = [ClipDevice(id: connected.identifier, name: existingName, rssi: 0)]
            peripherals = [connected.identifier: connected]
        } else {
            devices = []
            peripherals = [:]
            securityState = .scanning
            status = AppStrings.t("Scanning for paired computers...", "正在扫描已配对电脑...")
        }

        if autoReconnect,
           connectedPeripheral == nil,
           let savedStr = UserDefaults.standard.string(forKey: lastPeripheralDefaultsKey),
           let savedUUID = UUID(uuidString: savedStr),
           let retrieved = central.retrievePeripherals(withIdentifiers: [savedUUID]).first {
            let name = retrieved.name ?? AppStrings.t("Previously connected computer", "上次连接的电脑")
            peripherals[retrieved.identifier] = retrieved
            devices = [ClipDevice(id: retrieved.identifier, name: name, rssi: 0)]
            connect(to: ClipDevice(id: retrieved.identifier, name: name, rssi: 0), fallbackToScanOnFailure: true)
            return
        }

        central.scanForPeripherals(
            withServices: [profile.serviceUUID],
            options: [CBCentralManagerScanOptionAllowDuplicatesKey: false]
        )

        scanTimeoutTask?.cancel()
        scanTimeoutTask = Task { @MainActor in
            try? await Task.sleep(for: .seconds(10))
            guard !Task.isCancelled else { return }
            if central.isScanning {
                central.stopScan()
                if connectedPeripheral == nil {
                    securityState = .disconnected
                    status = devices.isEmpty
                        ? AppStrings.t("No paired computer found. Check that the computer is advertising.", "未发现已配对电脑，请确认电脑正在广播。")
                        : AppStrings.t("Select a computer to connect.", "请选择电脑建立连接。")
                }
            }
        }
    }

    func connect(to device: ClipDevice, fallbackToScanOnFailure: Bool = false) {
        guard let peripheral = peripherals[device.id] else { return }
        guard connectedPeripheral?.identifier != device.id, connectingPeripheralID != device.id else { return }
        disconnectCurrent()
        connectingPeripheralID = device.id
        isAutoReconnectingCachedPeripheral = fallbackToScanOnFailure
        scanTimeoutTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(10))
            guard !Task.isCancelled, let self, self.connectingPeripheralID == device.id else { return }
            let shouldFallback = self.isAutoReconnectingCachedPeripheral
            self.disconnectCurrent()
            if shouldFallback {
                // Cached peripheral identifier may be stale after Windows rotates its BLE RPA.
                self.scan(autoReconnect: false)
            } else {
                self.status = AppStrings.t("Connection timed out.", "连接超时。")
            }
        }
        securityState = .connecting
        status = AppStrings.t("Connecting...", "正在连接...")
        central.connect(peripheral)
    }

    func disconnectCurrent() {
        central.stopScan()
        if let id = connectingPeripheralID, let target = peripherals[id] {
            central.cancelPeripheralConnection(target)
        }
        scanTimeoutTask?.cancel()
        scanTimeoutTask = nil
        if let current = connectedPeripheral {
            central.cancelPeripheralConnection(current)
        }
        connectedPeripheral = nil
        connectingPeripheralID = nil
        isAutoReconnectingCachedPeripheral = false
        connectedDeviceID = nil
        writeCharacteristic = nil
        notifyCharacteristic = nil
        resetSessionCrypto()
        if isPaired {
            securityState = .disconnected
        }
    }

    /// Preferred iOS 16+ path invoked by SwiftUI PasteButton (zero permission prompt).
    @discardableResult
    func sendText(_ text: String) -> Bool {
        guard canSend, let session else {
            detail = AppStrings.t("Secure channel is not ready. Connect and authenticate first.", "安全通道尚未就绪，请先连接并完成认证。")
            return false
        }
        guard !text.isEmpty else {
            detail = AppStrings.t("Enter text to send.", "请输入要发送的文本。")
            return false
        }
        guard let utf8 = text.data(using: .utf8), utf8.count <= ClipBridgeCrypto.maximumClipboardBytes else {
            detail = AppStrings.t("Text exceeds the 64 KiB limit.", "文本超过 64 KiB 限制。")
            return false
        }

        do {
            let encryptedFrame = try session.encrypt(utf8)
            isSending = true
            sendProgress = 0
            detail = AppStrings.t("Encrypting and sending...", "正在加密发送...")
            enqueueMessage(encryptedFrame)
            return true
        } catch {
            detail = AppStrings.t("Encryption failed", "加密失败")
            return false
        }
    }

    func armAckTimeout() {
        ackTimeoutTask?.cancel()
        ackTimeoutTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(10))
            guard !Task.isCancelled, let self, self.isSending else { return }
            self.session?.cancelPending()
            self.isSending = false
            self.detail = AppStrings.t("Acknowledgement timed out.", "等待电脑确认超时，请重试。")
        }
    }

    func persistPsk(_ value: Data) -> Bool {
        do { try KeychainStore.savePsk(value); return true }
        catch {
            detail = AppStrings.t(
                "Could not save pairing key: \(error.localizedDescription)",
                "无法保存配对密钥：\(error.localizedDescription)"
            )
            return false
        }
    }

    func applyPsk(_ newPsk: Data, persist: Bool) {
        if persist && !persistPsk(newPsk) { return }
        psk = newPsk
        let profile = ClipBridgeCrypto.deriveBleProfile(psk: newPsk)
        bleProfile = profile
        keyFingerprint = profile.keyFingerprint
        securityState = .disconnected
        status = AppStrings.t("Paired (\(profile.keyFingerprint))", "已配对（\(profile.keyFingerprint)）")
    }

    func resetSessionCrypto() {
        session = nil
        ackTimeoutTask?.cancel()
        ackTimeoutTask = nil
        scanTimeoutTask?.cancel()
        scanTimeoutTask = nil
        writeInFlight = false
        pendingWriteChunks = []
        totalWriteChunksForCurrentTransfer = 0
        notifyReassembler.reset()
        isSending = false
        sendProgress = 0
        isAwaitingHandshakeAck = false
    }

    func startMutualAuthHandshake() {
        guard let psk else { return }
        resetSessionCrypto()
        securityState = .authenticating
        status = AppStrings.t("Authenticating computer...", "正在验证电脑身份...")

        let client = ClientSession(psk: psk)
        session = client
        isAwaitingHandshakeAck = true
        enqueueMessage(client.start())
    }

    func handleIncomingServerMessage(_ message: Data) {
        guard let session else { return }
        do {
            switch try session.receive(message) {
            case .finish(let frame): enqueueMessage(frame)
            case .ready:
                isAwaitingHandshakeAck = false
                securityState = .authenticated
                if let id = connectedPeripheral?.identifier {
                    UserDefaults.standard.set(id.uuidString, forKey: lastPeripheralDefaultsKey)
                }
                status = AppStrings.t("Authenticated", "已认证")
                detail = AppStrings.t("Secure channel ready", "安全通道已就绪")
            case .ack(_, let code):
                ackTimeoutTask?.cancel()
                isSending = false
                sendProgress = 1
                detail = code == 0 ? AppStrings.t("Clipboard updated", "剪贴板已更新") : AppStrings.t("Clipboard busy", "剪贴板正忙")
            }
        } catch { abortForSecurity(AppStrings.t("Authentication failed", "身份认证失败")) }
    }

    func refreshLocalizedStatus() {
        switch securityState {
        case .unpaired:
            status = AppStrings.t("Pair with a computer to begin.", "请先与电脑配对。")
            detail = ""
        case .disconnected:
            if let fp = keyFingerprint {
                status = AppStrings.t("Paired (\(fp))", "已配对（\(fp)）")
            } else {
                status = AppStrings.t("Bluetooth disconnected.", "蓝牙连接已断开。")
            }
            detail = ""
        case .scanning:
            status = AppStrings.t("Scanning for paired computers...", "正在扫描已配对电脑...")
            detail = ""
        case .connecting:
            status = AppStrings.t("Connecting...", "正在连接...")
            detail = ""
        case .authenticating:
            status = AppStrings.t("Authenticating computer...", "正在验证电脑身份...")
            detail = ""
        case .authenticated:
            status = AppStrings.t("Authenticated", "已认证")
            detail = AppStrings.t("Secure channel ready", "安全通道已就绪")
        case .securityBlocked(let warning):
            status = AppStrings.t("Suspicious device blocked", "已拦截可疑设备")
            detail = warning
        }
    }

    func abortForSecurity(_ warning: String) {
        resetSessionCrypto()
        if let peripheral = connectedPeripheral {
            central.cancelPeripheralConnection(peripheral)
        }
        connectedPeripheral = nil
        connectedDeviceID = nil
        securityState = .securityBlocked(warning)
        status = AppStrings.t("Suspicious device blocked", "已拦截可疑设备")
        detail = warning
    }

    func enqueueMessage(_ payload: Data) {
        guard let peripheral = connectedPeripheral else { return }
        let maxWrite = peripheral.maximumWriteValueLength(for: .withResponse)
        let effectiveChunk = max(20, min(maxWrite, 512))
        negotiatedChunkBytes = effectiveChunk

        let msgID = nextMessageID
        nextMessageID &+= 1
        if nextMessageID == 0 { nextMessageID = 1 }

        let chunks = ChunkCodec.split(messageID: msgID, payload: payload, maxChunkBytes: effectiveChunk)
        let wasIdle = !writeInFlight && pendingWriteChunks.isEmpty
        pendingWriteChunks.append(contentsOf: chunks)
        if isSending {
            totalWriteChunksForCurrentTransfer = max(1, chunks.count)
        }
        if wasIdle {
            sendNextChunk()
        }
    }

    func sendNextChunk() {
        guard !writeInFlight, let peripheral = connectedPeripheral,
              let characteristic = writeCharacteristic,
              !pendingWriteChunks.isEmpty else { return }
        let chunk = pendingWriteChunks.removeFirst()
        writeInFlight = true
        peripheral.writeValue(chunk, for: characteristic, type: .withResponse)
    }
}


