// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

import com.neomambi.freedom.mesh.domain.PeerID
import com.neomambi.freedom.mesh.protocol.PacketFlags.HAS_RECIPIENT
import com.neomambi.freedom.mesh.protocol.PacketFlags.HAS_ROUTE
import com.neomambi.freedom.mesh.protocol.PacketFlags.HAS_SIGNATURE
import com.neomambi.freedom.mesh.protocol.PacketFlags.IS_COMPRESSED

/**
 * Binary codec for the v2 packet header, with v1 support.
 *
 *  v2 header (15 bytes):
 *      Version(1) | Type(1) | TTL(1) | Timestamp(8 BE) | Flags(1) | PayloadLen(4 BE)
 *
 *  v1 header (13 bytes):
 *      Version(1) | Type(1) | TTL(1) | Timestamp(8 BE) | Flags(1) | PayloadLen(2 BE)
 *
 * After the header, in order:
 *      SenderID (8 bytes)
 *      RecipientID (8 bytes)               if HAS_RECIPIENT
 *      RouteCount(1) + Hops(N×8)           if HAS_ROUTE (v2 only)
 *      Payload (PayloadLen bytes)          possibly compressed (IS_COMPRESSED)
 *      Signature (64 bytes)                if HAS_SIGNATURE
 *
 * `encode` compresses `payload` automatically when it exceeds
 * [ProtocolConstants.PAYLOAD_COMPRESSION_MIN] and compression actually saves
 * bytes.
 */
object BinaryProtocol {

    /**
     * Serialises [packet] to its wire form. If [compressIfBeneficial] is true the
     * payload may be compressed (setting [PacketFlags.IS_COMPRESSED] internally).
     */
    fun encode(packet: BitchatPacket, compressIfBeneficial: Boolean = true): ByteArray {
        val (rawPayload, didCompress) = if (compressIfBeneficial) {
            PayloadCompression.maybeCompress(packet.payload)
        } else packet.payload to false

        var flags = packet.flags
        flags = if (didCompress) PacketFlags.set(flags, IS_COMPRESSED)
                else PacketFlags.clear(flags, IS_COMPRESSED)

        if (packet.recipientID != null) flags = PacketFlags.set(flags, HAS_RECIPIENT)
        if (packet.route.isNotEmpty())  flags = PacketFlags.set(flags, HAS_ROUTE)
        if (packet.signature != null)   flags = PacketFlags.set(flags, HAS_SIGNATURE)

        val isV2 = packet.version == ProtocolConstants.PROTOCOL_VERSION_V2
        val w = BinaryWriter(64 + rawPayload.size)

        w.writeByte(packet.version)
        w.writeByte(packet.type.value)
        w.writeByte(packet.ttl)
        w.writeUInt64(packet.timestampMs)
        w.writeByte(flags)
        if (isV2) {
            w.writeUInt32(rawPayload.size.toLong())
        } else {
            require(rawPayload.size <= 0xFFFF) {
                "Payload too large for v1 header (max 65535, got ${rawPayload.size})"
            }
            w.writeUInt16(rawPayload.size)
        }

        w.writeBytes(packet.senderID.bytes)
        if (PacketFlags.isSet(flags, HAS_RECIPIENT)) {
            val rid = packet.recipientID
                ?: error("HAS_RECIPIENT set but recipientID is null")
            w.writeBytes(rid.bytes)
        }
        if (PacketFlags.isSet(flags, HAS_ROUTE)) {
            require(isV2) { "HAS_ROUTE only available in protocol v2" }
            require(packet.route.size <= 255) { "Route too long" }
            w.writeUByte(packet.route.size)
            for (hop in packet.route) w.writeBytes(hop.bytes)
        }
        w.writeBytes(rawPayload)
        if (PacketFlags.isSet(flags, HAS_SIGNATURE)) {
            val sig = packet.signature
                ?: error("HAS_SIGNATURE set but signature is null")
            require(sig.size == ProtocolConstants.SIGNATURE_SIZE) {
                "Signature must be ${ProtocolConstants.SIGNATURE_SIZE} bytes"
            }
            w.writeBytes(sig)
        }

        return w.toByteArray()
    }

    /**
     * Deserialises bytes into a [BitchatPacket]. Handles v1 and v2 headers and
     * inflates transparently if `IS_COMPRESSED`. Returns null if the header is invalid.
     */
    fun decode(bytes: ByteArray): BitchatPacket? {
        if (bytes.size < ProtocolConstants.HEADER_LEN_V1) return null
        return runCatching { decodeStrict(bytes) }.getOrNull()
    }

    fun decodeStrict(bytes: ByteArray): BitchatPacket {
        val reader = BinaryReader(bytes)
        val version = reader.readByte()
        val typeByte = reader.readByte()
        val type = MessageType.fromBytea(typeByte) ?: error("Unknown MessageType=0x${typeByte.toString(16)}")
        val ttl = reader.readByte()
        // The TTL is chosen by the sender and is not signed (every relay decrements
        // it). Without this cap, a packet with TTL=255 is retransmitted 255 hops
        // across the mesh: free amplification for anyone in BLE range. It is rejected
        // in the codec so it never enters the pipeline, instead of clamping it and
        // spreading something no legitimate sender produces.
        require((ttl.toInt() and 0xFF) <= (ProtocolConstants.MAX_TTL.toInt() and 0xFF)) {
            "TTL out of range: ${ttl.toInt() and 0xFF} (max ${ProtocolConstants.MAX_TTL})"
        }
        val timestamp = reader.readUInt64()
        val flags = reader.readByte()
        val payloadLen = when (version) {
            ProtocolConstants.PROTOCOL_VERSION_V1 -> reader.readUInt16()
            ProtocolConstants.PROTOCOL_VERSION_V2 -> reader.readUInt32().toInt()
            else -> error("Unsupported protocol version=$version")
        }
        require(payloadLen >= 0) { "Negative payload length" }
        require(reader.remaining >= ProtocolConstants.PEER_ID_SIZE) { "Truncated: missing senderID" }
        val senderID = PeerID(reader.readBytes(ProtocolConstants.PEER_ID_SIZE))

        val recipientID = if (PacketFlags.isSet(flags, HAS_RECIPIENT)) {
            require(reader.remaining >= ProtocolConstants.PEER_ID_SIZE) { "Truncated: missing recipientID" }
            PeerID(reader.readBytes(ProtocolConstants.PEER_ID_SIZE))
        } else null

        val route: List<PeerID> = if (PacketFlags.isSet(flags, HAS_ROUTE)) {
            require(version == ProtocolConstants.PROTOCOL_VERSION_V2) {
                "HAS_ROUTE flag set on v1 header"
            }
            require(reader.remaining >= 1) { "Truncated: missing route count" }
            val n = reader.readUByte()
            require(reader.remaining >= n * ProtocolConstants.PEER_ID_SIZE) {
                "Truncated route ($n hops)"
            }
            List(n) { PeerID(reader.readBytes(ProtocolConstants.PEER_ID_SIZE)) }
        } else emptyList()

        require(reader.remaining >= payloadLen) {
            "Truncated payload (need=$payloadLen, have=${reader.remaining})"
        }
        val maxPayload = PacketPayloadLimits.maxPayloadBytes(type)
        require(payloadLen <= maxPayload) { "$type payload too large ($payloadLen > $maxPayload)" }
        var payload = reader.readBytes(payloadLen)
        var resultingFlags = flags
        if (PacketFlags.isSet(flags, IS_COMPRESSED)) {
            payload = PayloadCompression.decompress(payload)
            resultingFlags = PacketFlags.clear(resultingFlags, IS_COMPRESSED)
            require(payload.size <= maxPayload) {
                "decompressed $type payload too large (${payload.size} > $maxPayload)"
            }
        }

        val signature: ByteArray? = if (PacketFlags.isSet(flags, HAS_SIGNATURE)) {
            require(reader.remaining >= ProtocolConstants.SIGNATURE_SIZE) {
                "Truncated: missing signature"
            }
            reader.readBytes(ProtocolConstants.SIGNATURE_SIZE)
        } else null

        return BitchatPacket(
            version = version,
            type = type,
            ttl = ttl,
            timestampMs = timestamp,
            flags = resultingFlags,
            senderID = senderID,
            recipientID = recipientID,
            route = route,
            payload = payload,
            signature = signature,
        )
    }
}

/** Helper around MessageType.fromByte with a less ambiguous name. */
private fun MessageType.Companion.fromBytea(b: Byte): MessageType? = fromByte(b)
