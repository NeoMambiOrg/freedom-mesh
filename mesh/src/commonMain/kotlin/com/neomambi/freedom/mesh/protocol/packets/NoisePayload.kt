// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol.packets

/**
 * Inner payload after decrypting a MessageType.NOISE_ENCRYPTED.
 *
 *   [1 byte: type] [body bytes...]
 *
 * `body` is interpreted according to [type]:
 *   PRIVATE_MESSAGE  -> [PrivateMessagePacket]
 *   READ_RECEIPT     -> messageID UTF-8
 *   DELIVERED        -> messageID UTF-8
 *   FILE_TRANSFER    -> [BitchatFilePacket]
 *   VERIFY_CHALLENGE -> 32 random bytes
 *   VERIFY_RESPONSE  -> 64-byte Ed25519 signature
 *   FAVORITE_NOTIFY  -> nickname UTF-8
 */
data class NoisePayload(val type: Type, val body: ByteArray) {

    fun encode(): ByteArray {
        val out = ByteArray(1 + body.size)
        out[0] = type.value
        body.copyInto(out, 1)
        return out
    }

    override fun equals(other: Any?): Boolean =
        other is NoisePayload && type == other.type && body.contentEquals(other.body)

    override fun hashCode(): Int = type.hashCode() * 31 + body.contentHashCode()

    enum class Type(val value: Byte) {
        PRIVATE_MESSAGE(0x01),
        READ_RECEIPT(0x02),
        DELIVERED(0x03),
        FILE_TRANSFER(0x04),
        // ---- Groups (deprecated, feature removed) ----
        // The enum values are kept so the decoder does not throw if an old peer still
        // sends these types; the handler ignores them silently through the `else` of
        // `handleNoiseEncrypted`.
        GROUP_INVITE(0x06),
        GROUP_MESSAGE(0x07),
        GROUP_MEMBER_ADDED(0x08),
        GROUP_MEMBER_REMOVED(0x09),
        GROUP_JOIN_REQUEST(0x0A),
        // ---- Reserved ----
        VERIFY_CHALLENGE(0x10),
        VERIFY_RESPONSE(0x11),
        FAVORITE_NOTIFY(0x20);

        companion object {
            private val byValue = entries.associateBy { it.value }
            fun fromByte(b: Byte): Type? = byValue[b]
        }
    }

    companion object {
        fun decode(bytes: ByteArray): NoisePayload {
            require(bytes.isNotEmpty()) { "Empty NoisePayload" }
            val type = Type.fromByte(bytes[0])
                ?: error("Unknown NoisePayload type=0x${bytes[0].toString(16)}")
            val body = bytes.copyOfRange(1, bytes.size)
            return NoisePayload(type, body)
        }
    }
}
