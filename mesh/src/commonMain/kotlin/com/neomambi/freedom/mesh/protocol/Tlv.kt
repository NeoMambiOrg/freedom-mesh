// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

/**
 * Canonical Type-Length-Value codecs of the protocol.
 *
 *  - **TLV-8**:  [Type:1B] [Length:1B]      [Value:Length bytes]
 *  - **TLV-16**: [Type:1B] [Length:2B BE]   [Value:Length bytes]
 *  - **TLV-32**: [Type:1B] [Length:4B BE]   [Value:Length bytes]
 *
 * If a value exceeds the Length range (TLV-8 > 255, TLV-16 > 65535), several
 * TLVs with the same Type are emitted and the parser concatenates them in order.
 */
data class TlvEntry(val type: Byte, val value: ByteArray) {
    override fun equals(other: Any?): Boolean =
        other is TlvEntry && type == other.type && value.contentEquals(other.value)
    override fun hashCode(): Int = type.hashCode() * 31 + value.contentHashCode()
}

object Tlv {

    // ---- TLV-8 (Length = 1 byte) ----

    fun encode8(entries: List<TlvEntry>): ByteArray {
        val w = BinaryWriter()
        for (entry in entries) {
            writeChunkedTlv8(w, entry.type, entry.value)
        }
        return w.toByteArray()
    }

    private fun writeChunkedTlv8(w: BinaryWriter, type: Byte, value: ByteArray) {
        var offset = 0
        if (value.isEmpty()) {
            w.writeByte(type).writeUByte(0)
            return
        }
        while (offset < value.size) {
            val chunk = minOf(255, value.size - offset)
            w.writeByte(type).writeUByte(chunk).writeBytes(value.copyOfRange(offset, offset + chunk))
            offset += chunk
        }
    }

    fun decode8(bytes: ByteArray): List<TlvEntry> {
        val reader = BinaryReader(bytes)
        val out = ArrayList<TlvEntry>()
        val coalesce = HashMap<Byte, ArrayList<ByteArray>>()
        val order = ArrayList<Byte>()
        while (!reader.isExhausted) {
            if (reader.remaining < 2) error("Truncated TLV-8 header")
            val type = reader.readByte()
            val length = reader.readUByte()
            require(reader.remaining >= length) { "Truncated TLV-8 value (need=$length, have=${reader.remaining})" }
            val value = reader.readBytes(length)
            val bucket = coalesce.getOrPut(type) { order.add(type); ArrayList() }
            bucket.add(value)
        }
        for (t in order) {
            val parts = coalesce[t]!!
            val merged = if (parts.size == 1) parts[0] else concat(parts)
            out.add(TlvEntry(t, merged))
        }
        return out
    }

    // ---- TLV-16 (Length = 2 bytes BE) ----

    fun encode16(entries: List<TlvEntry>): ByteArray {
        val w = BinaryWriter()
        for (entry in entries) {
            require(entry.value.size <= 0xFFFF) {
                "TLV-16 value too large (${entry.value.size}); split or use TLV-32"
            }
            w.writeByte(entry.type).writeUInt16(entry.value.size).writeBytes(entry.value)
        }
        return w.toByteArray()
    }

    fun decode16(bytes: ByteArray): List<TlvEntry> {
        val reader = BinaryReader(bytes)
        val out = ArrayList<TlvEntry>()
        while (!reader.isExhausted) {
            if (reader.remaining < 3) error("Truncated TLV-16 header")
            val type = reader.readByte()
            val length = reader.readUInt16()
            require(reader.remaining >= length) { "Truncated TLV-16 value (need=$length, have=${reader.remaining})" }
            out.add(TlvEntry(type, reader.readBytes(length)))
        }
        return out
    }

    // ---- TLV-32 (Length = 4 bytes BE) ----

    fun encode32(entries: List<TlvEntry>): ByteArray {
        val w = BinaryWriter()
        for (entry in entries) {
            w.writeByte(entry.type).writeUInt32(entry.value.size.toLong()).writeBytes(entry.value)
        }
        return w.toByteArray()
    }

    fun decode32(bytes: ByteArray): List<TlvEntry> {
        val reader = BinaryReader(bytes)
        val out = ArrayList<TlvEntry>()
        while (!reader.isExhausted) {
            if (reader.remaining < 5) error("Truncated TLV-32 header")
            val type = reader.readByte()
            val length = reader.readUInt32().toInt()
            require(length >= 0) { "Negative TLV-32 length" }
            require(reader.remaining >= length) { "Truncated TLV-32 value" }
            out.add(TlvEntry(type, reader.readBytes(length)))
        }
        return out
    }

    private fun concat(parts: List<ByteArray>): ByteArray {
        val total = parts.sumOf { it.size }
        val out = ByteArray(total)
        var off = 0
        for (p in parts) {
            p.copyInto(out, off)
            off += p.size
        }
        return out
    }
}
