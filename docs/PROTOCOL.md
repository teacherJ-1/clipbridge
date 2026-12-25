# ClipBridge v2 (CBv2) 安全协议规范

本文档定义 Windows 接收端、iOS 发送端与 Android 发送端共同实现的 **CBv2** 离线 BLE 安全传输协议。

---

## 1. 离线配对密钥（PSK）与隐身 UUID 派生

Windows 首次启动通过 CSPRNG 生成 16 字节（128-bit）随机预共享密钥 `PSK`。
- 人类可读配对码：RFC 4648 Base32 无填充编码，每 4 字符插入 `-`（共 26 个 Base32 字符）。
- 二维码 URI 格式：`cb2://pair/<BASE32_PSK>`。

为了防止附近 BLE 扫描器识别 ClipBridge 指纹，服务与特征 UUID 不再硬编码，而是全部通过 `HKDF-SHA256` 离线派生：

- 固定 Salt：ASCII `"ClipBridge-v2-Salt"`
- 派生结果（按 RFC 4122 Version 4 变体置位：`bytes[6] = (bytes[6] & 0x0F) | 0x40`，`bytes[8] = (bytes[8] & 0x3F) | 0x80`，按 Big-Endian 规范格式化）：
  - `ServiceUUID`：`info = "cb2-ble-service-uuid"`，长度 16 字节
  - `WriteCharacteristicUUID`：`info = "cb2-ble-write-uuid"`，长度 16 字节（属性：`WriteWithResponse`）
  - `NotifyCharacteristicUUID`：`info = "cb2-ble-notify-uuid"`，长度 16 字节（属性：`Notify`）
  - `KeyFingerprint`：`info = "cb2-key-fingerprint"`，长度 4 字节，格式化为 `K-XXXX-XXXX`

> **隐私权衡说明（静态派生 ServiceUUID）**：按 PSK 离线派生随机形态的 `ServiceUUID` 可防止附近扫描器直接识别「这是一台运行 ClipBridge 的设备」，也支持手机在不暴露广播明文的前提下按 UUID 过滤发现。但在同一次配对周期内该 UUID 保持静态——若 Windows 长时间持续广播，近距离被动观察者仍可将其与同一台设备关联。建议在公共场所开启**隐身按需模式（Stealth Mode）**（空闲 60 秒自动停播），或在必要时通过**重置密钥（Rotate Key）**更换全新的 PSK 与 UUID。

---

## 2. 动态 MTU 分片帧格式（`ChunkCodec`）

由于 BLE 单包最大负载随协商 MTU 变化（20 ~ 512 字节），所有高层协议报文在写入/通知前均经统一分片：

```text
+------------------+------------------+------------------+--------------------+
| messageId (u16LE)| chunkIdx (u16LE) | chunkCnt (u16LE) | payload (1..506 B) |
+------------------+------------------+------------------+--------------------+
       2 bytes            2 bytes            2 bytes            variable
```

- 帧头固定 6 字节（Little-Endian），每片负载长度 `clamp(maxChunkBytes - 6, 14, 506)`。
- 重组滑动空闲超时：20 秒（每收到合法分片刷新）；最大消息长度：`64 KiB + 64 B`；最大分片数：`5000`。

---

## 3. 1-RTT 双向认证握手与密钥派生

1. **ClientHello (`0x01`, 83 字节)**：手机 → 电脑
   - `0x01 | version(0x02) | clientNonce(16B) | clientPubUncompressedP256(65B, 0x04||X||Y)`
2. **密钥协商与 Transcript**：
   - 双方使用临时 `secp256r1 (P-256)` 密钥对计算 32 字节原始 ECDH 共享密钥 `sharedSecret`。
   - `transcript = "CB2-HANDSHAKE" || 0x02 || clientNonce || clientPub || serverNonce || serverPub`
   - `ikm = sharedSecret || PSK`，`salt = clientNonce || serverNonce`
   - 通过 `HKDF-SHA256` 派生 4 把 32 字节会话密钥：
     - `serverAuthKey` (`info = "cb2-server-auth"`)
     - `clientAuthKey` (`info = "cb2-client-auth"`)
     - `clientToServerKey` (`info = "cb2-c2s-aes256"`)
     - `serverToClientKey` (`info = "cb2-s2c-aes256"`)
3. **ServerHello (`0x02`, 115 字节)**：电脑 → 手机
   - `serverTag = HMAC-SHA256(serverAuthKey, transcript)`（32 字节）
   - `0x02 | version(0x02) | serverNonce(16B) | serverPub(65B) | serverTag(32B)`
   - 手机使用恒定时间比较校验 `serverTag`；若失败立即断开并报钓鱼告警。
4. **ClientFinish (`0x03`, 33 字节)**：手机 → 电脑
   - `clientTag = HMAC-SHA256(clientAuthKey, transcript || serverTag)`（32 字节）
   - `0x03 | clientTag(32B)`
5. **SessionReady (`0x04`, 34 字节)**：电脑 → 手机
   - `header(2B) = 0x04 | status(0x00=OK)`
   - `mac(32B) = HMAC-SHA256(serverToClientKey, header)`
   - `frame = header | mac`。客户端以恒定时间校验 MAC，失败时立即断开并重置会话。

---

## 4. 加密剪贴板传输与防重放

- **ClipPayload (`0x10`)**：手机 → 电脑
  - `aad(10B) = 0x10 | sequence(u64LE) | payloadType(0x01=UTF8Text)`
  - `nonce(12B) = 0x00000000 | sequence(u64LE)`
  - `frame = aad(10B) || AES-256-GCM-Ciphertext || Tag(16B)`
  - 服务端强制要求 `sequence > lastAcceptedSequence`（初始为 0，单调严格递增），拦截任何历史重放。
- **ClipAck (`0x11`, 42 字节)**：电脑 → 手机
  - `header(10B) = 0x11 | sequence(u64LE) | status(0x00=written, 0x01=busy)`
  - `mac(32B) = HMAC-SHA256(serverToClientKey, header)`
  - `frame = header | mac`。客户端以恒定时间校验 MAC 并核对 `sequence` 与当前待确认序号一致，任何伪造或错序立即断开并重置会话。

---

## 5. 跨平台黄金测试向量（Windows / Android / iOS 互通校验）

所有端单元测试均验证以下确定性输出：

- `PSK`：`0102030405060708090A0B0C0D0E0F10`
- `ServiceUUID`：`ffaeb43f-eb6d-448d-b51f-e25af095e9b4`
- `WriteUUID`：`7f9f7b99-da7d-45b7-823f-b2de21652499`
- `NotifyUUID`：`2d492a76-7cec-4e64-a573-aa86b69ac938`
- `KeyFingerprint`：`K-F762-E2F1`
- 固定输入 `shared = [0xAA]*32`，`cNonce = [0x11]*16`，`sNonce = [0x22]*16`，`cPub = 0x04 || [0x33]*64`，`sPub = 0x04 || [0x44]*64`：
  - `clientToServerKey`（`cb2-c2s-aes256`）：`4556DA6A27EB3E85C44D3DFBE413D1CD4B15CCE3AE44637BC40FB34D22EB7BA3`
  - `serverToClientKey`（`cb2-s2c-aes256`）：`4B4CD729CE2AFAFD7C5963F0EFB53DDBADC13D9CD4D68E665A70557C0B2937E9`
  - `serverTag`：`3340ECA86E0B86A4DCDC7872A8EAC26E09BCE15A147D0D409EE7E357D8171841`
  - `clientTag`：`1E6E9A721A331EA38C7C1BDA3857DACFA95B231DA9A12ABDF1245422739B4DE2`
  - `SessionReady`（status = 0）：`040010DA0ADFBD19C1518B2D6B86CD8DA39A1367931624812E516EDC7DB1C0C8A3A6`
  - `ClipAck`（sequence = 7，status = 1）：`1107000000000000000103F90BAA8D08CFEC6CFAFF5DB1841A9D44617F41CB6FD788B7DF3CFA79C0C42E`
