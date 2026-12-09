// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol.packets

import com.neomambi.freedom.mesh.protocol.BinaryReader
import com.neomambi.freedom.mesh.protocol.BinaryWriter
import com.neomambi.freedom.mesh.protocol.Tlv
import com.neomambi.freedom.mesh.protocol.TlvEntry

/**
 * Private message payload, nested inside [NoisePayload.PRIVATE_MESSAGE].
 *
 * TLV-8:
 *   0x00 messageID (UUID string or 16 bytes — a string is used for readability)
 *   0x01 content (UTF-8, concatenated if > 255 bytes)
 *   0x02 originalTimestampMs (UInt64 BE, optional) — when the message was
 *        originally composed. When the user resends a failed message, the outer
 *        BitchatPacket carries `nowMs()` (to avoid replay-protection issues),
 *        but the receiver should place it in the chat by the original time, not
 *        the resend time. If absent (older peer), the receiver falls back to
 *        packet.timestampMs as before.
 */
data class PrivateMessagePacket(
    val messageID: String,
    val content: String,
    val originalTimestampMs: Long? = null,
) {
    fun encode(): ByteArray {
        val entries = mutableListOf(
            TlvEntry(TLV_MESSAGE_ID, messageID.encodeToByteArray()),
            TlvEntry(TLV_CONTENT, content.encodeToByteArray()),
        )
        if (originalTimestampMs != null) {
            entries.add(
                TlvEntry(
                    TLV_ORIGINAL_TIMESTAMP,
                    BinaryWriter().writeUInt64(originalTimestampMs).toByteArray(),
                ),
            )
        }
        return Tlv.encode8(entries)
    }

    companion object {
        const val TLV_MESSAGE_ID: Byte = 0x00
        const val TLV_CONTENT: Byte = 0x01
        const val TLV_ORIGINAL_TIMESTAMP: Byte = 0x02

        fun decode(bytes: ByteArray): PrivateMessagePacket {
            val entries = Tlv.decode8(bytes).associateBy { it.type }
            val id = entries[TLV_MESSAGE_ID]?.value?.decodeToString()
                ?: error("PrivateMessage missing messageID")
            val content = entries[TLV_CONTENT]?.value?.decodeToString()
                ?: error("PrivateMessage missing content")
            val originalTs = entries[TLV_ORIGINAL_TIMESTAMP]?.value
                ?.takeIf { it.size == 8 }
                ?.let { BinaryReader(it).readUInt64() }
            return PrivateMessagePacket(id, content, originalTs)
        }
    }
}
