// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

import com.neomambi.freedom.mesh.crypto.PrimitivesProvider
import com.neomambi.freedom.mesh.domain.PeerID

/**
 * High-level mesh packet. Conversion to/from bytes is done by [BinaryProtocol].
 *
 * @property version       0x01 (legacy) or 0x02 (current). We always produce v2.
 * @property type          [MessageType].
 * @property ttl           Remaining hops. Decremented on every relay.
 * @property timestampMs   ms since the UTC epoch.
 * @property flags         OR combination of [PacketFlags].
 * @property senderID      Origin (8 bytes).
 * @property recipientID   Direct recipient if `HAS_RECIPIENT` is set.
 * @property route         Intermediate PeerIDs if `HAS_ROUTE` is set (v2 only).
 * @property payload       "Logical" payload (uncompressed, padding already applied).
 * @property signature     64-byte Ed25519 signature if `HAS_SIGNATURE` is set.
 */
data class BitchatPacket(
    val version: Byte = ProtocolConstants.PROTOCOL_VERSION_CURRENT,
    val type: MessageType,
    val ttl: Byte,
    val timestampMs: Long,
    val flags: Byte,
    val senderID: PeerID,
    val recipientID: PeerID? = null,
    val route: List<PeerID> = emptyList(),
    val payload: ByteArray,
    val signature: ByteArray? = null,
) {

    val hasRecipient: Boolean get() = PacketFlags.isSet(flags, PacketFlags.HAS_RECIPIENT)
    val hasSignature: Boolean get() = PacketFlags.isSet(flags, PacketFlags.HAS_SIGNATURE)
    val isCompressed: Boolean get() = PacketFlags.isSet(flags, PacketFlags.IS_COMPRESSED)
    val hasRoute: Boolean get() = PacketFlags.isSet(flags, PacketFlags.HAS_ROUTE)
    val isBroadcast: Boolean get() = !hasRecipient

    /** Returns a copy with the TTL decremented, for relaying. */
    fun decrementTtl(decrement: Int = 1): BitchatPacket =
        copy(ttl = ((ttl.toInt() and 0xFF) - decrement).coerceAtLeast(0).toByte())

    /**
     * packetID = first 16 bytes of SHA-256(type || senderID || timestamp || payload).
     * Stable identifier used by deduplication and the GCS filter.
     */
    fun packetId(): ByteArray {
        val w = BinaryWriter(1 + 8 + 8 + payload.size)
        w.writeByte(type.value)
        w.writeBytes(senderID.bytes)
        w.writeUInt64(timestampMs)
        w.writeBytes(payload)
        val digest = PrimitivesProvider.sha256(w.toByteArray())
        return digest.copyOf(16)
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is BitchatPacket) return false
        return version == other.version &&
            type == other.type &&
            ttl == other.ttl &&
            timestampMs == other.timestampMs &&
            flags == other.flags &&
            senderID == other.senderID &&
            recipientID == other.recipientID &&
            route == other.route &&
            payload.contentEquals(other.payload) &&
            (signature?.contentEquals(other.signature ?: ByteArray(0)) ?: (other.signature == null))
    }

    override fun hashCode(): Int {
        var result = type.hashCode()
        result = 31 * result + ttl.toInt()
        result = 31 * result + timestampMs.hashCode()
        result = 31 * result + flags.toInt()
        result = 31 * result + senderID.hashCode()
        result = 31 * result + (recipientID?.hashCode() ?: 0)
        result = 31 * result + payload.contentHashCode()
        result = 31 * result + (signature?.contentHashCode() ?: 0)
        return result
    }

    companion object {
        /**
         * Builds an unsigned broadcast packet (no recipient).
         *
         * To sign it, pass it through
         * [com.neomambi.freedom.mesh.protocol.PacketSigning.sign], which sets
         * `HAS_SIGNATURE` together with the signature. Setting the flag without
         * attaching the signature makes [BinaryProtocol.encode] fail.
         */
        fun broadcast(
            type: MessageType,
            senderID: PeerID,
            payload: ByteArray,
            ttl: Byte = ProtocolConstants.DEFAULT_TTL,
            timestampMs: Long,
        ): BitchatPacket = BitchatPacket(
            type = type,
            ttl = ttl,
            timestampMs = timestampMs,
            flags = 0,
            senderID = senderID,
            payload = payload,
        )

        /** Builds an unsigned addressed packet (with recipient). */
        fun directed(
            type: MessageType,
            senderID: PeerID,
            recipientID: PeerID,
            payload: ByteArray,
            ttl: Byte = ProtocolConstants.DEFAULT_TTL,
            timestampMs: Long,
        ): BitchatPacket {
            val flags = PacketFlags.HAS_RECIPIENT
            return BitchatPacket(
                type = type,
                ttl = ttl,
                timestampMs = timestampMs,
                flags = flags,
                senderID = senderID,
                recipientID = recipientID,
                payload = payload,
            )
        }
    }
}
