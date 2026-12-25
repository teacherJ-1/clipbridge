import Foundation

enum ChunkCodec {
    static let headerSize = 6
    static let minimumPayloadSize = 14
    static let maximumPayloadSize = 506

    static func split(messageID: UInt16, payload: Data, maxChunkBytes: Int) -> [Data] {
        let payloadSize = max(minimumPayloadSize, min(maxChunkBytes - headerSize, maximumPayloadSize))
        let total = (payload.count + payloadSize - 1) / payloadSize
        return (0..<total).map { index in
            var chunk = Data()
            chunk.appendLE(messageID)
            chunk.appendLE(UInt16(index))
            chunk.appendLE(UInt16(total))
            let start = index * payloadSize
            let end = min(start + payloadSize, payload.count)
            let base = payload.startIndex
            chunk.append(payload[(base + start)..<(base + end)])
            return chunk
        }
    }
}

final class ChunkReassembler {
    static let maximumChunkCount = 5000
    static let maximumMessageBytes = 64 * 1024 + 64
    static let reassemblyTimeoutSeconds: TimeInterval = 20
    private let clock: () -> Date
    private var buffer = Data()
    private var currentMessageID: UInt16 = 0
    private var expectedChunkIndex: UInt16 = 0
    private var expectedChunkCount: UInt16 = 0
    private var lastActivityAt: Date?

    init(clock: @escaping () -> Date = Date.init) { self.clock = clock }

    func append(_ rawChunk: Data) -> Data? {
        let chunk = Data(rawChunk)
        guard chunk.count >= ChunkCodec.headerSize + 1 else {
            reset()
            return nil
        }

        let msgID = chunk.readUInt16LE(at: 0)
        let idx = chunk.readUInt16LE(at: 2)
        let total = chunk.readUInt16LE(at: 4)
        guard total > 0, idx < total else {
            reset()
            return nil
        }

        if total > Self.maximumChunkCount { reset(); return nil }
        if let lastActivityAt, clock().timeIntervalSince(lastActivityAt) > Self.reassemblyTimeoutSeconds { reset() }
        if idx == 0 {
            reset()
            currentMessageID = msgID
            expectedChunkCount = total
        }

        guard msgID == currentMessageID, total == expectedChunkCount, idx == expectedChunkIndex else {
            reset()
            return nil
        }

        let payload = chunk.subdata(in: ChunkCodec.headerSize..<chunk.count)
        guard buffer.count + payload.count <= Self.maximumMessageBytes else { reset(); return nil }
        buffer.append(payload)
        lastActivityAt = clock()
        expectedChunkIndex += 1

        if expectedChunkIndex == expectedChunkCount {
            let completed = buffer
            buffer = Data()
            currentMessageID = 0
            expectedChunkIndex = 0
            expectedChunkCount = 0
            lastActivityAt = nil
            return completed
        }
        return nil
    }

    func reset() {
        if !buffer.isEmpty {
            buffer.resetBytes(in: buffer.startIndex..<buffer.endIndex)
        }
        buffer.removeAll(keepingCapacity: false)
        currentMessageID = 0
        expectedChunkIndex = 0
        expectedChunkCount = 0
        lastActivityAt = nil
    }
}

extension Data {
    mutating func appendLE(_ value: UInt16) {
        var le = value.littleEndian
        Swift.withUnsafeBytes(of: &le) { append(contentsOf: $0) }
    }

    mutating func appendLE(_ value: UInt64) {
        var le = value.littleEndian
        Swift.withUnsafeBytes(of: &le) { append(contentsOf: $0) }
    }

    func readUInt16LE(at offset: Int) -> UInt16 {
        let base = startIndex + offset
        let low = UInt16(self[base])
        let high = UInt16(self[base + 1]) << 8
        return low | high
    }

    func readUInt64LE(at offset: Int) -> UInt64 {
        let base = startIndex + offset
        var result: UInt64 = 0
        for i in 0..<8 {
            result |= UInt64(self[base + i]) << UInt64(i * 8)
        }
        return result
    }
}
