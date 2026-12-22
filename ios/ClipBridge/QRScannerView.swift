import AVFoundation
import SwiftUI
import UIKit

struct QRScannerSheet: View {
    let onCodeFound: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var cameraError: String?

    var body: some View {
        NavigationStack {
            ZStack {
                if let cameraError {
                    VStack(spacing: 12) {
                        Image(systemName: "camera.fill")
                            .font(.largeTitle)
                            .foregroundStyle(.secondary)
                        Text(cameraError)
                            .multilineTextAlignment(.center)
                            .foregroundStyle(.secondary)
                    }
                    .padding()
                } else {
                    QRScannerRepresentable(
                        onCodeFound: { code in
                            onCodeFound(code)
                            dismiss()
                        },
                        onError: { error in
                            cameraError = error
                        }
                    )
                }
            }
            .navigationTitle(AppStrings.t("Scan Pairing QR Code", "扫描配对二维码"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(AppStrings.t("Cancel", "取消")) { dismiss() }
                }
            }
        }
    }
}

private struct QRScannerRepresentable: UIViewControllerRepresentable {
    let onCodeFound: (String) -> Void
    let onError: (String) -> Void

    func makeUIViewController(context: Context) -> QRScannerController {
        let controller = QRScannerController()
        controller.onCodeFound = onCodeFound
        controller.onError = onError
        return controller
    }

    func updateUIViewController(_ uiViewController: QRScannerController, context: Context) {}
}

private final class QRScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onCodeFound: ((String) -> Void)?
    var onError: ((String) -> Void)?

    private let sessionQueue = DispatchQueue(label: "local.clipbridge.camera")
    private var closing = false
    private let session = AVCaptureSession()
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private var hasReported = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black

        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            configureSession()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                DispatchQueue.main.async {
                    if granted {
                        self?.configureSession()
                    } else {
                    self?.onError?(AppStrings.t("Camera access was denied. Allow access in Settings or enter the pairing code manually.", "未授予相机权限。请在系统设置中允许访问相机，或手动输入配对码。"))
                    }
                }
            }
        default:
            onError?(AppStrings.t("Camera access was denied. Allow access in Settings or enter the pairing code manually.", "未授予相机权限。请在系统设置中允许访问相机，或手动输入配对码。"))
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        closing = true
        sessionQueue.async { [session] in session.stopRunning() }
    }

    private func configureSession() {
        guard !closing else { return }
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else {
            onError?(AppStrings.t("Unable to start the camera. Enter the pairing code manually.", "无法启动摄像头，请手动输入配对码。"))
            return
        }

        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else {
            onError?(AppStrings.t("Unable to initialize QR scanning.", "无法初始化二维码扫描器。"))
            return
        }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]

        let preview = AVCaptureVideoPreviewLayer(session: session)
        preview.videoGravity = .resizeAspectFill
        preview.frame = view.bounds
        view.layer.addSublayer(preview)
        previewLayer = preview

        sessionQueue.async { [session] in
            session.startRunning()
        }
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard !hasReported,
              let obj = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
              let code = obj.stringValue,
              !code.isEmpty else {
            return
        }
        hasReported = true
        sessionQueue.async { [session] in session.stopRunning() }
        onCodeFound?(code)
    }
}

