import SwiftUI

enum SketchColors {
    static let paperBg = Color(red: 250/255, green: 246/255, blue: 238/255)      // #FAF6EE
    static let cardBg = Color(red: 255/255, green: 253/255, blue: 248/255)       // #FFFDF8
    static let ink = Color(red: 36/255, green: 41/255, blue: 47/255)             // #24292F
    static let muted = Color(red: 95/255, green: 107/255, blue: 122/255)         // #5F6B7A
    static let shadow = Color(red: 214/255, green: 207/255, blue: 194/255)       // #D6CFC2
    static let accentOrange = Color(red: 230/255, green: 100/255, blue: 36/255)  // #E66424
    static let accentTeal = Color(red: 15/255, green: 118/255, blue: 110/255)    // #0F766E
    static let accentGreen = Color(red: 16/255, green: 185/255, blue: 129/255)   // #10B981
}

final class AppLanguage: ObservableObject {
    @AppStorage("clipbridge_lang") var code: String = UserDefaults.standard.string(forKey: "clipbridge_lang") ?? "en" {
        willSet { objectWillChange.send() }
    }

    var isZh: Bool { code == "zh" }
    var toggleLabel: String { isZh ? "EN" : "中文" }

    func toggle() {
        code = isZh ? "en" : "zh"
    }

    func t(_ en: String, _ zh: String) -> String {
        isZh ? zh : en
    }
}

@main
struct ClipBridgeApp: App {
    @StateObject private var model = ClipBridgeViewModel()
    @StateObject private var lang = AppLanguage()

    var body: some Scene {
        WindowGroup {
            ContentView(model: model, lang: lang)
        }
    }
}

private struct ContentView: View {
    @ObservedObject var model: ClipBridgeViewModel
    @ObservedObject var lang: AppLanguage
    @State private var showingQRScanner = false
    @State private var showingManualPair = false
    @State private var manualPairInput = ""
    @State private var pairError: String?
    @State private var quickText = ""
    @State private var pendingFingerprint = ""
    @State private var pendingPairInput: String?
    @State private var showPairReplacementAlert = false

    var body: some View {
        NavigationStack {
            ZStack {
                SketchColors.paperBg.ignoresSafeArea()
                VStack(spacing: 16) {
                    if !model.isPaired {
                        unpairedView
                    } else {
                        pairedView
                    }
                }
                .padding()
            }
            .navigationTitle("ClipBridge")
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button {
                        lang.toggle()
                        model.refreshLocalizedStatus()
                    } label: {
                        Text(lang.toggleLabel)
                            .font(.caption.bold())
                            .foregroundStyle(SketchColors.ink)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                            .background(SketchColors.cardBg, in: Capsule())
                            .overlay(Capsule().stroke(SketchColors.ink, lineWidth: 1.5))
                    }
                }
                if model.isPaired {
                    ToolbarItem(placement: .navigationBarTrailing) {
                        Menu {
                            Button {
                                showingQRScanner = true
                            } label: {
                                Label(lang.t("Rescan QR Code", "重新扫码配对"), systemImage: "qrcode.viewfinder")
                            }
                            Button {
                                manualPairInput = ""
                                pairError = nil
                                showingManualPair = true
                            } label: {
                                Label(lang.t("Enter Pairing Code", "手动输入配对码"), systemImage: "keyboard")
                            }
                            Divider()
                            Button(role: .destructive) {
                                model.unpair()
                            } label: {
                                Label(lang.t("Unpair Device", "解除当前配对"), systemImage: "trash")
                            }
                        } label: {
                            Image(systemName: "key.fill")
                                .foregroundStyle(SketchColors.ink)
                        }
                        .accessibilityLabel(lang.t("Pairing Key Management", "配对密钥管理"))
                    }
                }
            }
            .onOpenURL { url in
                guard url.scheme?.lowercased() == "cb2" else { return }
                do {
                    let key = try ClipBridgeCrypto.parsePairingInput(url.absoluteString)
                    pendingFingerprint = ClipBridgeCrypto.deriveBleProfile(psk: key).keyFingerprint
                    pendingPairInput = url.absoluteString
                    showPairReplacementAlert = true
                } catch {
                    pairError = error.localizedDescription
                    showingManualPair = true
                }
            }
            .alert(lang.t("Replace pairing key?", "替换配对密钥？"), isPresented: $showPairReplacementAlert) {
                Button(lang.t("Cancel", "取消"), role: .cancel) {
                    pendingPairInput = nil
                    pendingFingerprint = ""
                }
                Button(lang.t("Replace", "替换"), role: .destructive) {
                    if let pendingPairInput, let err = model.pair(using: pendingPairInput) {
                        pairError = err
                        showingManualPair = true
                    }
                    pendingPairInput = nil
                    pendingFingerprint = ""
                }
            } message: {
                Text(lang.t("New fingerprint: \(pendingFingerprint). Replace the current key?", "新指纹为 \(pendingFingerprint)，是否替换当前密钥？"))
            }
            .sheet(isPresented: $showingQRScanner) {
                QRScannerSheet { scanned in
                    do {
                        let key = try ClipBridgeCrypto.parsePairingInput(scanned)
                        if model.isPaired {
                            pendingFingerprint = ClipBridgeCrypto.deriveBleProfile(psk: key).keyFingerprint
                            pendingPairInput = scanned
                            showPairReplacementAlert = true
                        } else if let err = model.pair(using: scanned) {
                            pairError = err
                            showingManualPair = true
                        }
                    } catch {
                        pairError = error.localizedDescription
                        showingManualPair = true
                    }
                }
            }
            .sheet(isPresented: $showingManualPair) {
                NavigationStack {
                    Form {
                        Section(lang.t("Enter the pairing code shown on Windows", "输入 Windows 端显示的配对码")) {
                            TextField(lang.t("e.g. ABCD-EFGH-...", "例如：ABCD-EFGH-..."), text: $manualPairInput)
                                .textInputAutocapitalization(.characters)
                                .autocorrectionDisabled()
                                .font(.system(.body, design: .monospaced))
                        }
                        if let pairError {
                            Section {
                                Text(pairError)
                                    .foregroundStyle(.red)
                                    .font(.footnote)
                            }
                        }
                    }
                    .navigationTitle(lang.t("Enter Pairing Code", "手动输入配对码"))
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .cancellationAction) {
                            Button(lang.t("Cancel", "取消")) { showingManualPair = false }
                        }
                        ToolbarItem(placement: .confirmationAction) {
                            Button(lang.t("Pair", "确认配对")) {
                                if let err = model.pair(using: manualPairInput) {
                                    pairError = err
                                } else {
                                    showingManualPair = false
                                }
                            }
                            .disabled(manualPairInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                    }
                }
                .presentationDetents([.medium])
            }
        }
    }

    private var unpairedView: some View {
        VStack(spacing: 18) {
            Spacer()
            VStack(spacing: 14) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 52))
                    .foregroundStyle(SketchColors.accentTeal)
                Text(lang.t("Offline Secure Pairing", "离线安全配对"))
                    .font(.title2.bold())
                    .foregroundStyle(SketchColors.ink)
                Text(lang.t(
                    "Scan the QR code displayed in Windows ClipBridge.\nBLE service UUIDs and session keys are derived offline to block probing and spoofing.",
                    "首次使用请扫描 Windows 端 ClipBridge 显示的二维码。\n蓝牙服务 UUID 与加密密钥均由配对码离线派生，防止附近设备探测与冒充劫持。"
                ))
                .font(.subheadline)
                .foregroundStyle(SketchColors.muted)
                .multilineTextAlignment(.center)
            }
            .padding(20)
            .background(SketchColors.cardBg, in: RoundedRectangle(cornerRadius: 14))
            .overlay(RoundedRectangle(cornerRadius: 14).stroke(SketchColors.ink, lineWidth: 1.8))
            .shadow(color: SketchColors.shadow, radius: 0, x: 3, y: 3)

            Button {
                showingQRScanner = true
            } label: {
                Label(lang.t("Scan Computer QR Code", "扫描电脑二维码"), systemImage: "qrcode.viewfinder")
                    .frame(maxWidth: .infinity)
                    .frame(height: 48)
            }
            .buttonStyle(.borderedProminent)
            .tint(SketchColors.accentOrange)

            Button {
                manualPairInput = ""
                pairError = nil
                showingManualPair = true
            } label: {
                Label(lang.t("Enter Pairing Code Manually", "手动输入配对码"), systemImage: "keyboard")
                    .frame(maxWidth: .infinity)
                    .frame(height: 44)
            }
            .buttonStyle(.bordered)
            .tint(SketchColors.ink)
            Spacer()
        }
    }

    private var pairedView: some View {
        VStack(spacing: 14) {
            // Security status banner
            HStack(spacing: 10) {
                Image(systemName: shieldIcon)
                    .foregroundStyle(shieldColor)
                    .font(.title3)
                VStack(alignment: .leading, spacing: 2) {
                    Text(model.status)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(SketchColors.ink)
                    if let fp = model.keyFingerprint {
                        Text(lang.t("Key \(fp) · P-256 + AES-256-GCM", "指纹 \(fp) · P-256 + AES-256-GCM"))
                            .font(.caption2)
                            .foregroundStyle(SketchColors.muted)
                    }
                }
                Spacer()
                Button {
                    model.scan(autoReconnect: false)
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .foregroundStyle(SketchColors.ink)
                }
                .accessibilityLabel(lang.t("Rescan for computers", "重新扫描电脑"))
            }
            .padding(12)
            .background(SketchColors.cardBg, in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).stroke(SketchColors.ink, lineWidth: 1.6))
            .shadow(color: SketchColors.shadow, radius: 0, x: 2, y: 2)

            // Device list
            List(model.devices) { device in
                Button {
                    model.connect(to: device)
                } label: {
                    HStack {
                        Image(systemName: "desktopcomputer")
                            .foregroundStyle(SketchColors.muted)
                        Text(device.name)
                            .foregroundStyle(SketchColors.ink)
                        Spacer()
                        if model.connectedDeviceID == device.id {
                            if model.securityState == .authenticated {
                                Label(lang.t("Verified", "已认证"), systemImage: "checkmark.shield.fill")
                                    .font(.caption)
                                    .foregroundStyle(SketchColors.accentGreen)
                            } else {
                                ProgressView()
                                    .controlSize(.small)
                            }
                        }
                    }
                }
                .listRowBackground(SketchColors.cardBg)
            }
            .listStyle(.plain)
            .scrollContentBackground(.hidden)
            .background(SketchColors.cardBg, in: RoundedRectangle(cornerRadius: 12))
            .overlay(RoundedRectangle(cornerRadius: 12).stroke(SketchColors.ink, lineWidth: 1.5))
            .overlay {
                if model.devices.isEmpty {
                    VStack(spacing: 8) {
                        Image(systemName: "dot.radiowaves.left.and.right")
                            .font(.title2)
                            .foregroundStyle(SketchColors.muted)
                        Text(lang.t("No Paired Computer Found", "未发现已配对的电脑"))
                            .font(.headline)
                            .foregroundStyle(SketchColors.ink)
                        Text(lang.t(
                            "Start advertising in Windows ClipBridge (or click Wake 60s in stealth mode), then tap refresh.",
                            "先在 Windows 上开启广播（若处于隐身模式请点“唤醒广播”），再点右上角刷新。"
                        ))
                        .font(.footnote)
                        .foregroundStyle(SketchColors.muted)
                        .multilineTextAlignment(.center)
                    }
                    .padding()
                }
            }

            if model.isSending {
                ProgressView(value: model.sendProgress)
                    .progressViewStyle(.linear)
                    .tint(SketchColors.accentOrange)
            }

            // Primary 1-Tap PasteButton (No iOS 16+ "Allow Paste" confirmation dialog!)
            VStack(spacing: 10) {
                PasteButton(payloadType: String.self) { strings in
                    if let text = strings.first {
                        model.sendText(text)
                    }
                }
                .labelStyle(.titleAndIcon)
                .buttonBorderShape(.roundedRectangle(radius: 12))
                .tint(SketchColors.accentOrange)
                .disabled(!model.canSend)

                HStack(spacing: 8) {
                    TextField(lang.t("Or type text to send...", "或在此直接输入文本发送..."), text: $quickText)
                        .textFieldStyle(.roundedBorder)
                        .disabled(!model.canSend)
                    Button(lang.t("Send", "发送")) {
                        if model.sendText(quickText) { quickText = "" }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(SketchColors.accentOrange)
                    .disabled(!model.canSend || quickText.isEmpty)
                }
            }

            if !model.detail.isEmpty {
                Text(model.detail)
                    .font(.footnote)
                    .foregroundStyle(isSecurityBlocked ? .red : SketchColors.muted)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private var isSecurityBlocked: Bool {
        if case .securityBlocked = model.securityState { return true }
        return false
    }

    private var shieldIcon: String {
        switch model.securityState {
        case .authenticated: return "checkmark.shield.fill"
        case .securityBlocked: return "exclamationmark.shield.fill"
        case .authenticating, .connecting: return "lock.rotation"
        default: return "shield.lefthalf.filled"
        }
    }

    private var shieldColor: Color {
        switch model.securityState {
        case .authenticated: return SketchColors.accentGreen
        case .securityBlocked: return .red
        case .authenticating, .connecting: return .blue
        default: return SketchColors.accentOrange
        }
    }
}
