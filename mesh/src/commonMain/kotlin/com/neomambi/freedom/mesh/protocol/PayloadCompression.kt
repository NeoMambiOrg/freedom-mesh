// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

import com.neomambi.freedom.mesh.platform.Compression

/**
 * DEFLATE compression for payloads >= [ProtocolConstants.PAYLOAD_COMPRESSION_MIN].
 *
 * Layout when compressed:
 *
 *     [originalSize: 2 bytes BE] [deflated bytes...]
 *
 * The [PacketFlags.IS_COMPRESSED] flag says the payload uses this format.
 */
object PayloadCompression {

    /**
     * @return (payload, compressed?) pair. If compression does not shrink it, the
     *         original payload is returned untouched with `compressed = false`.
     */
    fun maybeCompress(payload: ByteArray): Pair<ByteArray, Boolean> {
        if (payload.size < ProtocolConstants.PAYLOAD_COMPRESSION_MIN) return payload to false
        if (payload.size > 0xFFFF) return payload to false // originalSize does not fit in 2 bytes
        val deflated = runCatching { Compression.deflate(payload) }.getOrNull() ?: return payload to false
        if (deflated.size + 2 >= payload.size) return payload to false
        val out = ByteArray(deflated.size + 2)
        out[0] = ((payload.size ushr 8) and 0xFF).toByte()
        out[1] = (payload.size and 0xFF).toByte()
        deflated.copyInto(out, 2)
        return out to true
    }

    fun decompress(payload: ByteArray): ByteArray {
        require(payload.size >= 2) { "Compressed payload missing size header" }
        val originalSize = ((payload[0].toInt() and 0xFF) shl 8) or (payload[1].toInt() and 0xFF)
        require(originalSize > 0) { "Invalid original size in compressed payload" }
        val deflated = payload.copyOfRange(2, payload.size)
        // Zip-bomb defence: DEFLATE cannot compress beyond ~1032:1, so a higher ratio
        // can only be declared by a malformed payload.
        require(originalSize.toLong() <= deflated.size.toLong() * ProtocolConstants.PAYLOAD_COMPRESSION_MAX_RATIO) {
            "Decompression bomb detected (ratio ${originalSize / deflated.size.toDouble()})"
        }
        return Compression.inflate(deflated, originalSize)
    }
}
