import CoreBluetooth
import Foundation

extension ClipBridgeViewModel: CBCentralManagerDelegate {
    nonisolated func centralManagerDidUpdateState(_ central: CBCentralManager) {
        Task { @MainActor in
            isBluetoothReady = central.state == .poweredOn
            if central.state == .poweredOn {
                if isPaired {
                    scan(autoReconnect: true)
                } else {
                    status = AppStrings.t("Bluetooth is ready. Scan the computer QR code to pair.", "蓝牙已就绪，请扫描电脑二维码配对。")
                }
            } else {
                status = AppStrings.t("Bluetooth connection unavailable.", "蓝牙连接不可用。")
            }
        }
    }

    nonisolated func centralManager(
        _ central: CBCentralManager,
        didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        Task { @MainActor in
            guard central.isScanning, connectingPeripheralID == nil else { return }
            let name = peripheral.name ?? (advertisementData[CBAdvertisementDataLocalNameKey] as? String) ?? AppStrings.t("Windows computer", "Windows 电脑")
            peripherals[peripheral.identifier] = peripheral
            peripheral.delegate = self
            if !devices.contains(where: { $0.id == peripheral.identifier }) {
                devices.append(ClipDevice(id: peripheral.identifier, name: name, rssi: RSSI.intValue))
            }

        }
    }

    nonisolated func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        Task { @MainActor in
            guard connectingPeripheralID == peripheral.identifier, let profile = bleProfile else { return }
            connectingPeripheralID = nil
            isAutoReconnectingCachedPeripheral = false
            scanTimeoutTask?.cancel()
            connectedPeripheral = peripheral
            connectedDeviceID = peripheral.identifier
            peripheral.delegate = self
            securityState = .authenticating
            session = psk.map { ClientSession(psk: $0) }
            status = AppStrings.t("Connected. Discovering secure service...", "已连接，正在发现安全服务...")
            peripheral.discoverServices([profile.serviceUUID])
        }
    }

    nonisolated func centralManager(_ central: CBCentralManager, didFailToConnect peripheral: CBPeripheral, error: Error?) {
        Task { @MainActor in
            guard connectingPeripheralID == peripheral.identifier || connectedPeripheral?.identifier == peripheral.identifier else { return }
            let shouldFallback = isAutoReconnectingCachedPeripheral
            isAutoReconnectingCachedPeripheral = false
            connectedPeripheral = nil
            connectingPeripheralID = nil
            connectedDeviceID = nil
            resetSessionCrypto()
            if shouldFallback {
                scan(autoReconnect: false)
                return
            }
            securityState = .disconnected
            status = AppStrings.t("Connection failed.", "连接失败。")
            detail = error?.localizedDescription ?? AppStrings.t("Check that Bluetooth is on and the computer is advertising.", "请确认蓝牙已开启且电脑正在广播。")
        }
    }

    nonisolated func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        Task { @MainActor in
            guard connectedPeripheral?.identifier == peripheral.identifier || connectingPeripheralID == peripheral.identifier else { return }
            connectingPeripheralID = nil
            isAutoReconnectingCachedPeripheral = false
            let wasBlocked: Bool
            if case .securityBlocked = securityState { wasBlocked = true } else { wasBlocked = false }

            connectedPeripheral = nil
            writeCharacteristic = nil
            notifyCharacteristic = nil
            connectedDeviceID = nil
            resetSessionCrypto()

            if !wasBlocked && isPaired {
                securityState = .disconnected
                status = AppStrings.t("Bluetooth disconnected.", "蓝牙连接已断开。")
                detail = AppStrings.t("Scan to reconnect.", "请扫描以重新连接。")
            }
        }
    }
}

extension ClipBridgeViewModel: CBPeripheralDelegate {
    nonisolated func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        Task { @MainActor in
            guard peripheral.identifier == connectedPeripheral?.identifier else { return }
            guard error == nil,
                  let profile = bleProfile,
                  let service = peripheral.services?.first(where: { $0.uuid == profile.serviceUUID }) else {
                status = AppStrings.t("Secure service was not found.", "未找到匹配的安全服务。")
                detail = error?.localizedDescription ?? AppStrings.t("Check the pairing key and scan again.", "请确认配对密钥一致后重新扫描。")
                disconnectCurrent()
                return
            }
            peripheral.discoverCharacteristics(
                [profile.writeCharacteristicUUID, profile.notifyCharacteristicUUID],
                for: service
            )
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didDiscoverCharacteristicsFor service: CBService, error: Error?) {
        Task { @MainActor in
            guard peripheral.identifier == connectedPeripheral?.identifier else { return }
            guard error == nil,
                  let profile = bleProfile,
                  let writeChar = service.characteristics?.first(where: { $0.uuid == profile.writeCharacteristicUUID }),
                  let notifyChar = service.characteristics?.first(where: { $0.uuid == profile.notifyCharacteristicUUID }) else {
                status = AppStrings.t("Secure channel setup failed.", "加密通道初始化失败。")
                detail = error?.localizedDescription ?? AppStrings.t("Matching BLE characteristics were not found.", "未找到匹配的写入与通知特征。")
                disconnectCurrent()
                return
            }

            writeCharacteristic = writeChar
            notifyCharacteristic = notifyChar
            negotiatedChunkBytes = max(20, min(peripheral.maximumWriteValueLength(for: .withResponse), 512))
            peripheral.setNotifyValue(true, for: notifyChar)
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didUpdateNotificationStateFor characteristic: CBCharacteristic, error: Error?) {
        Task { @MainActor in
            guard peripheral.identifier == connectedPeripheral?.identifier, characteristic === notifyCharacteristic else { return }
            if let error {
                status = AppStrings.t("Could not enable secure notifications.", "无法启用安全通知。")
                detail = error.localizedDescription
                disconnectCurrent()
                return
            }
            if characteristic.isNotifying {
                startMutualAuthHandshake()
            }
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didUpdateValueFor characteristic: CBCharacteristic, error: Error?) {
        let capturedError = error
        let capturedData = characteristic.value
        let peripheralID = peripheral.identifier
        Task { @MainActor in
            guard peripheralID == connectedPeripheral?.identifier, capturedError == nil,
                  let capturedData,
                  characteristic.uuid == notifyCharacteristic?.uuid else { return }
            if let message = notifyReassembler.append(capturedData) {
                handleIncomingServerMessage(message)
            }
        }
    }

    nonisolated func peripheral(_ peripheral: CBPeripheral, didWriteValueFor characteristic: CBCharacteristic, error: Error?) {
        Task { @MainActor in
            guard peripheral.identifier == connectedPeripheral?.identifier else { return }
            writeInFlight = false
            if let error {
                session?.cancelPending()
                pendingWriteChunks = []
                isSending = false
                if isAwaitingHandshakeAck {
                    abortForSecurity(AppStrings.t("Encrypted BLE write failed.", "加密蓝牙写入失败。"))
                } else {
                    detail = AppStrings.t("Bluetooth write failed. Try again.", "蓝牙写入失败，请重试。")
                }
                return
            }

            if isSending && totalWriteChunksForCurrentTransfer > 0 {
                let sent = totalWriteChunksForCurrentTransfer - pendingWriteChunks.count
                sendProgress = min(0.95, Double(sent) / Double(totalWriteChunksForCurrentTransfer))
            }

            if !pendingWriteChunks.isEmpty {
                sendNextChunk()
            } else {
                if isSending { armAckTimeout() }
            }
        }
    }
}

