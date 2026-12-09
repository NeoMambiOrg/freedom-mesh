// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol.packets

import com.neomambi.freedom.mesh.protocol.BinaryReader
import com.neomambi.freedom.mesh.protocol.BinaryWriter
import com.neomambi.freedom.mesh.protocol.MessageType

/**
 * Payload of a MessageType.FRAGMENT.
 *
 *  [fragmentID: 8 bytes] [index: 2B BE] [total: 2B BE] [originalType: 1B] [data...]
 *
 *  fragmentID is random: it groups the chunks of one large message.
 *  The reassembly key is `(senderID, fragmentID)`.
 */
data class FragmentPayload(
    val fragmentID: ByteArray,
    val index: Int,
    val total: Int,
    val originalType: MessageType,
    val data: ByteArray,
) {

    init {
        require(fragmentID.size == FRAGMENT_ID_SIZE) {
            "fragmentID must be $FRAGMENT_ID_SIZE bytes"
        }
        require(index in 0..0xFFFF) { "index out of range" }
        require(total in 1..0xFFFF) { "total out of range" }
        require(index < total) { "index >= total" }
    }

    fun encode(): ByteArray {
        val w = BinaryWriter(13 + data.size)
        w.writeBytes(fragmentID)
        w.writeUInt16(index)
        w.writeUInt16(total)
        w.writeByte(originalType.value)
        w.writeBytes(data)
        return w.toByteArray()
    }

    override fun equals(other: Any?): Boolean = other is FragmentPayload &&
        fragmentID.contentEquals(other.fragmentID) &&
        index == other.index &&
        total == other.total &&
        originalType == other.originalType &&
        data.contentEquals(other.data)

    override fun hashCode(): Int {
        var h = fragmentID.contentHashCode()
        h = 31 * h + index
        h = 31 * h + total
        h = 31 * h + originalType.hashCode()
        h = 31 * h + data.contentHashCode()
        return h
    }

    companion object {
        const val FRAGMENT_ID_SIZE = 8
        const val HEADER_SIZE = FRAGMENT_ID_SIZE + 2 + 2 + 1

        fun decode(bytes: ByteArray): FragmentPayload {
            require(bytes.size >= HEADER_SIZE) { "FragmentPayload too short" }
            val r = BinaryReader(bytes)
            val id = r.readBytes(FRAGMENT_ID_SIZE)
            val index = r.readUInt16()
            val total = r.readUInt16()
            val typeByte = r.readByte()
            val type = MessageType.fromByte(typeByte)
                ?: error("Unknown originalType=0x${typeByte.toString(16)}")
            val data = if (r.remaining > 0) r.readBytes(r.remaining) else ByteArray(0)
            return FragmentPayload(id, index, total, type, data)
        }
    }
}
