// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

import com.neomambi.freedom.mesh.crypto.PrimitivesProvider

/**
 * Ed25519 signatures over mesh packets (`ANNOUNCE`, `LEAVE` and plaintext
 * content).
 *
 * ## What is signed and why
 *
 * The signing preimage only covers fields that are **immutable end to end**.
 * Deliberately excluded:
 *
 *  - `ttl`: every relay decrements it. Signing it would invalidate the packet
 *    on the first hop.
 *  - `flags`: `IS_COMPRESSED` is set/cleared inside
 *    [BinaryProtocol.encode]/[BinaryProtocol.decodeStrict] depending on size,
 *    and `HAS_SIGNATURE` changes precisely when signing. The rest of the flag
 *    information is already represented explicitly in the preimage (presence
 *    of a recipient).
 *  - `route`: mutable by design (v2 source routing).
 *
 * Everything that determines the packet's meaning — who sends it, to whom, of
 * which type, when and with what content — is covered.
 *
 * ## Domain separation
 *
 * The preimage starts with [DOMAIN], so a signature produced here cannot be
 * reused as a valid signature in another context that signs with the same
 * Ed25519 key (for example the relay's `REGISTER`).
 *
 * ## Explicit length
 *
 * The payload is preceded by its 4-byte length so the preimage is unambiguous:
 * without it, moving bytes between two adjacent variable-length fields would
 * produce the same preimage with a different meaning.
 */
object PacketSigning {

    private val DOMAIN = "neomambi/pkt-sig/v1\u0000".encodeToByteArray()

    /** Canonical bytes covered by the signature of [packet]. */
    fun signingPreimage(packet: BitchatPacket): ByteArray {
        val recipient = packet.recipientID
        val w = BinaryWriter(DOMAIN.size + 32 + packet.payload.size)
        w.writeBytes(DOMAIN)
        w.writeByte(packet.version)
        w.writeByte(packet.type.value)
        w.writeUInt64(packet.timestampMs)
        w.writeBytes(packet.senderID.bytes)
        if (recipient != null) {
            w.writeUByte(1)
            w.writeBytes(recipient.bytes)
        } else {
            w.writeUByte(0)
        }
        w.writeUInt32(packet.payload.size.toLong())
        w.writeBytes(packet.payload)
        return w.toByteArray()
    }

    /**
     * Returns a copy of [packet] signed with [signingPrivateSeed] (32-byte Ed25519
     * seed) and with `HAS_SIGNATURE` set.
     */
    fun sign(packet: BitchatPacket, signingPrivateSeed: ByteArray): BitchatPacket {
        require(signingPrivateSeed.size == ProtocolConstants.ED25519_KEY_SIZE) {
            "Signing seed must be ${ProtocolConstants.ED25519_KEY_SIZE} bytes"
        }
        val signature = PrimitivesProvider.ed25519Sign(signingPreimage(packet), signingPrivateSeed)
        return packet.copy(
            flags = PacketFlags.set(packet.flags, PacketFlags.HAS_SIGNATURE),
            signature = signature,
        )
    }

    /**
     * Checks the signature of [packet] against [signingPublicKey].
     *
     * Returns `false` — never throws — on any anomaly: missing signature, wrong
     * size, invalid key or failed verification. The data comes from the network
     * and an attacker controls its shape.
     */
    fun verify(packet: BitchatPacket, signingPublicKey: ByteArray?): Boolean {
        if (signingPublicKey == null) return false
        if (signingPublicKey.size != ProtocolConstants.ED25519_KEY_SIZE) return false
        val signature = packet.signature ?: return false
        if (signature.size != ProtocolConstants.SIGNATURE_SIZE) return false
        return runCatching {
            PrimitivesProvider.ed25519Verify(signingPreimage(packet), signature, signingPublicKey)
        }.getOrDefault(false)
    }
}
