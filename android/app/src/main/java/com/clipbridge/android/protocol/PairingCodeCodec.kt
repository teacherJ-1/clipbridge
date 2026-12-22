package com.clipbridge.android.protocol

import java.io.ByteArrayOutputStream
import java.util.Locale

object PairingCodeCodec {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    fun parse(input: String): ByteArray {
        var cleaned = input.trim()
        if (cleaned.isEmpty()) throw ClipBridgeCryptoException("Pairing code cannot be empty")
        val lower = cleaned.lowercase(Locale.ROOT)
        cleaned = when {
            lower.startsWith("cb2://pair/") -> cleaned.substring("cb2://pair/".length)
            lower.startsWith("cb2://") -> cleaned.substring("cb2://".length)
            lower.startsWith("cb2:") -> cleaned.substring(4)
            else -> cleaned
        }
        val output = ByteArrayOutputStream()
        var buffer = 0
        var bits = 0
        var symbols = 0
        for (ch in cleaned) {
            if (ch in "- _\r\n\t=") continue
            val idx = ALPHABET.indexOf(ch.uppercaseChar())
            if (idx < 0) throw ClipBridgeCryptoException("Pairing code contains invalid character: $ch")
            buffer = ((buffer shl 5) or idx) and 0x7FFF
            bits += 5
            symbols++
            if (bits >= 8) {
                output.write((buffer ushr (bits - 8)) and 0xFF)
                bits -= 8
            }
        }
        if (symbols != 26 || (buffer and 3) != 0) {
            throw ClipBridgeCryptoException("Invalid Base32 length or non-zero trailing bits")
        }
        return output.toByteArray()
    }

    fun encode(data: ByteArray): String {
        val sb = StringBuilder()
        var buffer = 0
        var bits = 0
        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 255)
            bits += 8
            while (bits >= 5) {
                sb.append(ALPHABET[(buffer ushr (bits - 5)) and 31])
                bits -= 5
            }
        }
        if (bits > 0) sb.append(ALPHABET[(buffer shl (5 - bits)) and 31])
        return sb.toString()
    }

    fun format(psk: ByteArray): String = encode(psk).chunked(4).joinToString("-")
}
