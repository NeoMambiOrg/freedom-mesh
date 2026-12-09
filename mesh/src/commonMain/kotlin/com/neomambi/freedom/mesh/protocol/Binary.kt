// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

/**
 * Compact big-endian (network order) binary readers / writers.
 * No extra allocations on the protocol's hot paths.
 */
class BinaryReader(val bytes: ByteArray, private var offset: Int = 0) {
    val position: Int get() = offset
    val remaining: Int get() = bytes.size - offset
    val isExhausted: Boolean get() = remaining <= 0

    fun skip(n: Int) {
        require(n >= 0 && remaining >= n) { "skip out of range: $n vs $remaining" }
        offset += n
    }

    fun readByte(): Byte {
        require(remaining >= 1) { "EOF reading byte" }
        return bytes[offset++]
    }

    fun readUByte(): Int = readByte().toInt() and 0xFF

    fun readUInt16(): Int {
        require(remaining >= 2) { "EOF reading uint16" }
        val hi = bytes[offset].toInt() and 0xFF
        val lo = bytes[offset + 1].toInt() and 0xFF
        offset += 2
        return (hi shl 8) or lo
    }

    fun readUInt32(): Long {
        require(remaining >= 4) { "EOF reading uint32" }
        var result = 0L
        for (i in 0 until 4) {
            result = (result shl 8) or (bytes[offset + i].toLong() and 0xFF)
        }
        offset += 4
        return result
    }

    fun readUInt64(): Long {
        require(remaining >= 8) { "EOF reading uint64" }
        var result = 0L
        for (i in 0 until 8) {
            result = (result shl 8) or (bytes[offset + i].toLong() and 0xFF)
        }
        offset += 8
        return result
    }

    fun readBytes(n: Int): ByteArray {
        require(n >= 0 && remaining >= n) { "EOF reading $n bytes (remaining=$remaining)" }
        val out = bytes.copyOfRange(offset, offset + n)
        offset += n
        return out
    }
}

class BinaryWriter(initialCapacity: Int = 64) {
    private var buf = ByteArray(initialCapacity)
    private var size = 0

    val length: Int get() = size

    private fun ensure(additional: Int) {
        if (size + additional <= buf.size) return
        var newCap = buf.size * 2
        while (newCap < size + additional) newCap *= 2
        buf = buf.copyOf(newCap)
    }

    fun writeByte(value: Byte): BinaryWriter {
        ensure(1)
        buf[size++] = value
        return this
    }

    fun writeUByte(value: Int): BinaryWriter = writeByte((value and 0xFF).toByte())

    fun writeUInt16(value: Int): BinaryWriter {
        ensure(2)
        buf[size++] = ((value ushr 8) and 0xFF).toByte()
        buf[size++] = (value and 0xFF).toByte()
        return this
    }

    fun writeUInt32(value: Long): BinaryWriter {
        ensure(4)
        for (i in 3 downTo 0) {
            buf[size++] = ((value ushr (i * 8)) and 0xFF).toByte()
        }
        return this
    }

    fun writeUInt64(value: Long): BinaryWriter {
        ensure(8)
        for (i in 7 downTo 0) {
            buf[size++] = ((value ushr (i * 8)) and 0xFF).toByte()
        }
        return this
    }

    fun writeBytes(value: ByteArray): BinaryWriter {
        ensure(value.size)
        value.copyInto(buf, size)
        size += value.size
        return this
    }

    fun toByteArray(): ByteArray = buf.copyOf(size)
}
