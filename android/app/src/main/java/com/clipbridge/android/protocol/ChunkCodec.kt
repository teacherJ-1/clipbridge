package com.clipbridge.android.protocol

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Arrays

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
    private var buffer = ByteArrayOutputStream()
    private var currentMessageId = 0
    private var expectedChunkIndex = 0
    private var expectedChunkCount = 0
    private var lastActivityMs = 0L

    fun append(chunk: ByteArray): ByteArray? {
        if (buffer.size() > 0 && clockMs() - lastActivityMs > REASSEMBLY_TIMEOUT_MS) reset()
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
        if (buffer.size() + payloadLength > MAX_MESSAGE_BYTES) { reset(); return null }
        buffer.write(chunk, ChunkCodec.HEADER_SIZE, payloadLength)
        lastActivityMs = clockMs()
        expectedChunkIndex++

        if (expectedChunkIndex == expectedChunkCount) {
            val completed = buffer.toByteArray()
            reset()
            return completed
        }
        return null
    }

    fun reset() {
        buffer.toByteArray().fill(0)
        buffer = ByteArrayOutputStream()
        currentMessageId = 0
        expectedChunkIndex = 0
        expectedChunkCount = 0
        lastActivityMs = 0L
    }
}
