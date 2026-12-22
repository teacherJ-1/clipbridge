// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ClipBridgeProtocol",
    platforms: [.macOS(.v13), .iOS(.v16)],
    targets: [
        .target(name: "ClipBridgeProtocol", path: "ClipBridge", exclude: ["ClipBridgeApp.swift", "ClipBridgeViewModel.swift", "BluetoothDelegates.swift", "QRScannerView.swift", "KeychainStore.swift", "Info.plist", "README.md"], sources: ["ClipBridgeCrypto.swift", "ChunkCodec.swift", "ClientSession.swift", "AppStrings.swift"]),
        .testTarget(name: "ClipBridgeProtocolTests", dependencies: ["ClipBridgeProtocol"], path: "Tests/ClipBridgeProtocolTests")
    ]
)
