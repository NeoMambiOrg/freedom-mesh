// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.sync

/**
 * MSB-first bit writer over a growable buffer. Used by the Golomb-Rice encoder
 * of [GcsFilter].
 */
internal class BitWriter {
    private val buffer = mutableListOf<Byte>()
    private var current: Int = 0
    private var bits: Int = 0 // 0..7

    /** Writes the least significant bit of [b] to the stream. */
    fun writeBit(b: Int) {
        current = (current shl 1) or (b and 1)
        bits++
        if (bits == 8) {
            buffer += current.toByte()
            current = 0
            bits = 0
        }
    }

    /** Writes the [n] low bits of [value] (MSB-first). */
    fun writeBits(value: Long, n: Int) {
        for (i in n - 1 downTo 0) writeBit(((value ushr i) and 1L).toInt())
    }

    /** Closes the stream, padding the last partial byte with zeros. */
    fun finish(): ByteArray {
        if (bits > 0) {
            current = current shl (8 - bits)
            buffer += current.toByte()
            current = 0
            bits = 0
        }
        return buffer.toByteArray()
    }
}

/**
 * MSB-first bit reader over a byte buffer. Returns 0 when reading past the end
 * of the buffer (consistent with zero padding).
 */
internal class BitReader(private val bytes: ByteArray) {
    private var byteIdx = 0
    private var bitIdx = 0 // 0 = MSB, 7 = LSB

    fun readBit(): Int {
        if (byteIdx >= bytes.size) return 0
        val b = (bytes[byteIdx].toInt() ushr (7 - bitIdx)) and 1
        bitIdx++
        if (bitIdx == 8) {
            bitIdx = 0
            byteIdx++
        }
        return b
    }

    fun readBits(n: Int): Long {
        var result = 0L
        for (i in 0 until n) result = (result shl 1) or readBit().toLong()
        return result
    }

    fun isExhausted(): Boolean = byteIdx >= bytes.size
}
