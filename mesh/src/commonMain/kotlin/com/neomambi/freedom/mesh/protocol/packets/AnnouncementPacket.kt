// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol.packets

import com.neomambi.freedom.mesh.domain.PeerID
import com.neomambi.freedom.mesh.protocol.ProtocolConstants
import com.neomambi.freedom.mesh.protocol.Tlv
import com.neomambi.freedom.mesh.protocol.TlvEntry

/**
 * Payload of MessageType.ANNOUNCE.
 *
 * TLV-8:
 *   0x01 nickname (UTF-8)
 *   0x02 noisePublicKey (32 bytes)
 *   0x03 signingPublicKey (32 bytes)
 *   0x04 directNeighbors (N × 8 bytes, N <= 10) — optional
 *   0x05 capabilities (bitfield, 1+ bytes BE) — optional
 *
 * Clients older than 0x05 ignore TLVs they do not know, so adding capabilities
 * does not break compatibility with them.
 */
data class AnnouncementPacket(
    val nickname: String,
    val noisePublicKey: ByteArray,
    val signingPublicKey: ByteArray,
    val directNeighbors: List<PeerID> = emptyList(),
    val capabilities: Int = 0,
) {
    init {
        require(nickname.encodeToByteArray().size in 1..255 * 4) { "Nickname too large" }
        require(noisePublicKey.size == ProtocolConstants.NOISE_KEY_SIZE) {
            "Noise public key must be ${ProtocolConstants.NOISE_KEY_SIZE} bytes"
        }
        require(signingPublicKey.size == ProtocolConstants.ED25519_KEY_SIZE) {
            "Signing public key must be ${ProtocolConstants.ED25519_KEY_SIZE} bytes"
        }
        require(directNeighbors.size <= 10) { "Too many neighbors (max 10)" }
    }

    fun encode(): ByteArray {
        val entries = mutableListOf<TlvEntry>()
        entries.add(TlvEntry(TLV_NICKNAME, nickname.encodeToByteArray()))
        entries.add(TlvEntry(TLV_NOISE_KEY, noisePublicKey))
        entries.add(TlvEntry(TLV_SIGNING_KEY, signingPublicKey))
        if (directNeighbors.isNotEmpty()) {
            val concatenated = ByteArray(directNeighbors.size * ProtocolConstants.PEER_ID_SIZE)
            var offset = 0
            for (peer in directNeighbors) {
                peer.bytes.copyInto(concatenated, offset)
                offset += ProtocolConstants.PEER_ID_SIZE
            }
            entries.add(TlvEntry(TLV_NEIGHBORS, concatenated))
        }
        if (capabilities != 0) {
            entries.add(TlvEntry(TLV_CAPABILITIES, byteArrayOf((capabilities and 0xFF).toByte())))
        }
        return Tlv.encode8(entries)
    }

    override fun equals(other: Any?): Boolean = other is AnnouncementPacket &&
        nickname == other.nickname &&
        noisePublicKey.contentEquals(other.noisePublicKey) &&
        signingPublicKey.contentEquals(other.signingPublicKey) &&
        directNeighbors == other.directNeighbors &&
        capabilities == other.capabilities

    override fun hashCode(): Int {
        var h = nickname.hashCode()
        h = 31 * h + noisePublicKey.contentHashCode()
        h = 31 * h + signingPublicKey.contentHashCode()
        h = 31 * h + directNeighbors.hashCode()
        h = 31 * h + capabilities
        return h
    }

    companion object {
        const val TLV_NICKNAME: Byte = 0x01
        const val TLV_NOISE_KEY: Byte = 0x02
        const val TLV_SIGNING_KEY: Byte = 0x03
        const val TLV_NEIGHBORS: Byte = 0x04
        const val TLV_CAPABILITIES: Byte = 0x05

        /**
         * The peer signs its plaintext MESSAGE and FILE_TRANSFER packets. If it
         * announces this, an unsigned packet from it is an impersonation and is dropped.
         */
        const val CAP_SIGNED_PUBLIC = 0x01

        fun decode(bytes: ByteArray): AnnouncementPacket {
            val entries = Tlv.decode8(bytes).associateBy { it.type }

            val nicknameBytes = entries[TLV_NICKNAME]?.value
                ?: error("ANNOUNCE missing nickname (TLV 0x01)")
            val noiseKey = entries[TLV_NOISE_KEY]?.value
                ?: error("ANNOUNCE missing noise public key (TLV 0x02)")
            val signingKey = entries[TLV_SIGNING_KEY]?.value
                ?: error("ANNOUNCE missing signing public key (TLV 0x03)")
            val neighborsBytes = entries[TLV_NEIGHBORS]?.value

            val neighbors: List<PeerID> = if (neighborsBytes != null) {
                require(neighborsBytes.size % ProtocolConstants.PEER_ID_SIZE == 0) {
                    "Neighbors TLV size not multiple of ${ProtocolConstants.PEER_ID_SIZE}"
                }
                List(neighborsBytes.size / ProtocolConstants.PEER_ID_SIZE) { i ->
                    val start = i * ProtocolConstants.PEER_ID_SIZE
                    PeerID(neighborsBytes.copyOfRange(start, start + ProtocolConstants.PEER_ID_SIZE))
                }
            } else emptyList()

            // Big-endian bitfield; only the low 32 bits matter.
            val capabilities = entries[TLV_CAPABILITIES]?.value
                ?.takeLast(4)
                ?.fold(0) { acc, b -> (acc shl 8) or (b.toInt() and 0xFF) }
                ?: 0

            return AnnouncementPacket(
                nickname = nicknameBytes.decodeToString(),
                noisePublicKey = noiseKey,
                signingPublicKey = signingKey,
                directNeighbors = neighbors,
                capabilities = capabilities,
            )
        }
    }
}
