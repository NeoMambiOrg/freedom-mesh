// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol.packets

import com.neomambi.freedom.mesh.protocol.BinaryReader
import com.neomambi.freedom.mesh.protocol.BinaryWriter

/**
 * Payload of [MessageType.FILE_TRANSFER] or [NoisePayload.FILE_TRANSFER].
 *
 * Variable-size TLVs (mix of 16-bit and 32-bit lengths):
 *   0x01 FILE_NAME  (length 2 BE)  UTF-8
 *   0x02 FILE_SIZE  (length 2 BE = 4)  UInt32 BE
 *   0x03 MIME_TYPE  (length 2 BE)  UTF-8
 *   0x04 CONTENT    (length 4 BE)  bytes
 *   0x05 MESSAGE_ID (length 2 BE)  UTF-8 — optional, for deduplication at the receiver
 *
 * Forward compatibility: a receiver skips TLVs it does not understand (the
 * `else` branch of the `when` in decode). That is what allowed adding
 * [TLV_MESSAGE_ID] without breaking implementations that only knew 0x01–0x04.
 */
data class BitchatFilePacket(
    val fileName: String,
    val mimeType: String,
    val sizeBytes: Long,
    val content: ByteArray,
    val messageId: String? = null,
) {

    init {
        require(sizeBytes >= 0) { "File size must be non-negative" }
        require(sizeBytes <= 0xFFFFFFFFL) { "File size exceeds UInt32 range" }
    }

    fun encode(): ByteArray {
        val w = BinaryWriter()
        // FILE_NAME
        val nameBytes = fileName.encodeToByteArray()
        w.writeByte(TLV_FILE_NAME).writeUInt16(nameBytes.size).writeBytes(nameBytes)
        // FILE_SIZE
        w.writeByte(TLV_FILE_SIZE).writeUInt16(4)
            .writeUInt32(sizeBytes)
        // MIME_TYPE
        val mimeBytes = mimeType.encodeToByteArray()
        w.writeByte(TLV_MIME_TYPE).writeUInt16(mimeBytes.size).writeBytes(mimeBytes)
        // CONTENT (32-bit length)
        w.writeByte(TLV_CONTENT).writeUInt32(content.size.toLong()).writeBytes(content)
        // Optional MESSAGE_ID — only emitted when present.
        messageId?.let {
            val idBytes = it.encodeToByteArray()
            w.writeByte(TLV_MESSAGE_ID).writeUInt16(idBytes.size).writeBytes(idBytes)
        }
        return w.toByteArray()
    }

    override fun equals(other: Any?): Boolean = other is BitchatFilePacket &&
        fileName == other.fileName &&
        mimeType == other.mimeType &&
        sizeBytes == other.sizeBytes &&
        content.contentEquals(other.content) &&
        messageId == other.messageId

    override fun hashCode(): Int {
        var h = fileName.hashCode()
        h = 31 * h + mimeType.hashCode()
        h = 31 * h + sizeBytes.hashCode()
        h = 31 * h + content.contentHashCode()
        h = 31 * h + (messageId?.hashCode() ?: 0)
        return h
    }

    companion object {
        const val TLV_FILE_NAME: Byte = 0x01
        const val TLV_FILE_SIZE: Byte = 0x02
        const val TLV_MIME_TYPE: Byte = 0x03
        const val TLV_CONTENT: Byte = 0x04
        const val TLV_MESSAGE_ID: Byte = 0x05

        fun decode(bytes: ByteArray): BitchatFilePacket {
            val r = BinaryReader(bytes)
            var fileName: String? = null
            var mimeType: String? = null
            var sizeBytes: Long? = null
            var content: ByteArray? = null
            var messageId: String? = null
            while (!r.isExhausted) {
                val type = r.readByte()
                when (type) {
                    TLV_FILE_NAME -> {
                        val len = r.readUInt16()
                        fileName = r.readBytes(len).decodeToString()
                    }
                    TLV_FILE_SIZE -> {
                        val len = r.readUInt16()
                        require(len == 4) { "FILE_SIZE TLV must be 4 bytes, got $len" }
                        sizeBytes = r.readUInt32()
                    }
                    TLV_MIME_TYPE -> {
                        val len = r.readUInt16()
                        mimeType = r.readBytes(len).decodeToString()
                    }
                    TLV_CONTENT -> {
                        val len = r.readUInt32().toInt()
                        require(len >= 0) { "CONTENT TLV negative length" }
                        content = r.readBytes(len)
                    }
                    TLV_MESSAGE_ID -> {
                        val len = r.readUInt16()
                        messageId = r.readBytes(len).decodeToString()
                    }
                    else -> {
                        // unknown TLVs are assumed to have a 16-bit BE length
                        val len = r.readUInt16()
                        r.readBytes(len)
                    }
                }
            }
            return BitchatFilePacket(
                fileName = fileName ?: error("BitchatFilePacket missing FILE_NAME"),
                mimeType = mimeType ?: error("BitchatFilePacket missing MIME_TYPE"),
                sizeBytes = sizeBytes ?: error("BitchatFilePacket missing FILE_SIZE"),
                content = content ?: error("BitchatFilePacket missing CONTENT"),
                messageId = messageId,
            )
        }
    }
}
