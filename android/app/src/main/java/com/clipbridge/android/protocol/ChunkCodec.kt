package com.clipbridge.android.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder

object ChunkCodec {
    const val HEADER_SIZE = 6
    const val MINIMUM_PAYLOAD_SIZE = 14
    const val MAXIMUM_PAYLOAD_SIZE = 506
    const val MAXIMUM_CHUNK_COUNT = 5000

    fun split(messageId: Int, payload: ByteArray, maxChunkBytes: Int): List<ByteArray> {
        require(payload.isNotEmpty()) { "Payload cannot be empty" }
        val payloadPerChunk = (maxChunkBytes - HEADER_SIZE).coerceIn(MINIMUM_PAYLOAD_SIZE, MAXIMUM_PAYLOAD_SIZE)
        val total = (payload.size + payloadPerChunk - 1) / payloadPerChunk
        require(total <= MAXIMUM_CHUNK_COUNT) { "Message exceeds maximum chunk count" }

        val chunks = ArrayList<ByteArray>(total)
        for (i in 0 until total) {
            val start = i * payloadPerChunk
            val len = minOf(payloadPerChunk, payload.size - start)
            val chunk = ByteArray(HEADER_SIZE + len)
            val bb = ByteBuffer.wrap(chunk, 0, HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN)
            bb.putShort((messageId and 0xFFFF).toShort())
            bb.putShort((i and 0xFFFF).toShort())
            bb.putShort((total and 0xFFFF).toShort())
            System.arraycopy(payload, start, chunk, HEADER_SIZE, len)
            chunks.add(chunk)
        }
        return chunks
    }
}

class ChunkReassembler(private val clockMs: () -> Long = System::currentTimeMillis) {
    companion object { const val MAX_MESSAGE_BYTES = 64 * 1024 + 64; const val REASSEMBLY_TIMEOUT_MS = 20_000L }
    private var buffer = ByteArray(0)
    private var bufferSize = 0
    private var currentMessageId = 0
    private var expectedChunkIndex = 0
    private var expectedChunkCount = 0
    private var lastActivityMs = 0L

    fun append(chunk: ByteArray): ByteArray? {
        if (bufferSize > 0 && clockMs() - lastActivityMs > REASSEMBLY_TIMEOUT_MS) reset()
        if (chunk.size < ChunkCodec.HEADER_SIZE + 1) {
            reset()
            return null
        }

        val bb = ByteBuffer.wrap(chunk, 0, ChunkCodec.HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN)
        val msgId = bb.short.toInt() and 0xFFFF
        val idx = bb.short.toInt() and 0xFFFF
        val total = bb.short.toInt() and 0xFFFF

        if (total == 0 || idx >= total || total > ChunkCodec.MAXIMUM_CHUNK_COUNT) {
            reset()
            return null
        }

        if (idx == 0) {
            reset()
            currentMessageId = msgId
            expectedChunkCount = total
        }

        if (msgId != currentMessageId || total != expectedChunkCount || idx != expectedChunkIndex) {
            reset()
            return null
        }

        val payloadLength = chunk.size - ChunkCodec.HEADER_SIZE
        val required = bufferSize + payloadLength
        if (required > MAX_MESSAGE_BYTES) {
            reset()
            return null
        }
        ensureCapacity(required)
        System.arraycopy(chunk, ChunkCodec.HEADER_SIZE, buffer, bufferSize, payloadLength)
        bufferSize = required
        lastActivityMs = clockMs()
        expectedChunkIndex++

        if (expectedChunkIndex == expectedChunkCount) {
            val completed = buffer.copyOf(bufferSize)
            reset()
            return completed
        }
        return null
    }

    private fun ensureCapacity(required: Int) {
        if (required <= buffer.size) return
        var nextCapacity = maxOf(256, buffer.size * 2)
        while (nextCapacity < required) {
            nextCapacity *= 2
        }
        nextCapacity = minOf(nextCapacity, MAX_MESSAGE_BYTES)
        val next = ByteArray(nextCapacity)
        if (bufferSize > 0) {
            System.arraycopy(buffer, 0, next, 0, bufferSize)
        }
        buffer.fill(0)
        buffer = next
    }

    fun reset() {
        if (buffer.isNotEmpty()) {
            buffer.fill(0)
            buffer = ByteArray(0)
        }
        bufferSize = 0
        currentMessageId = 0
        expectedChunkIndex = 0
        expectedChunkCount = 0
        lastActivityMs = 0L
    }
}
