// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.domain

import com.neomambi.freedom.mesh.crypto.PrimitivesProvider
import com.neomambi.freedom.mesh.protocol.ProtocolConstants
import com.neomambi.freedom.mesh.util.toHexString

/**
 * Peer identifier on the mesh. 8 bytes — the first part of the SHA-256
 * fingerprint of the static Noise public key.
 *
 * Implements `equals` and `hashCode` by content (not by byte array reference).
 */
class PeerID(val bytes: ByteArray) {
    init {
        require(bytes.size == ProtocolConstants.PEER_ID_SIZE) {
            "PeerID must be ${ProtocolConstants.PEER_ID_SIZE} bytes, got ${bytes.size}"
        }
    }

    /** 16-character hex representation, for display or as a key. */
    fun toHex(): String = bytes.toHexString()

    override fun equals(other: Any?): Boolean =
        other is PeerID && bytes.contentEquals(other.bytes)

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun toString(): String = "PeerID(${toHex()})"

    companion object {
        fun fromHex(hex: String): PeerID {
            require(hex.length == ProtocolConstants.PEER_ID_SIZE * 2) {
                "PeerID hex must be ${ProtocolConstants.PEER_ID_SIZE * 2} chars"
            }
            val bytes = ByteArray(ProtocolConstants.PEER_ID_SIZE) { i ->
                hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
            return PeerID(bytes)
        }

        /**
         * Canonical derivation `peerID = SHA-256(noiseStaticPublic)[0..7]`.
         *
         * This is what makes identity verifiable on the mesh: any receiver can
         * recompute the PeerID from the Noise public key carried in the ANNOUNCE and
         * check that it matches the packet's `senderID`. Without this derivation an
         * attacker could announce someone else's PeerID with their own keys.
         *
         * @see fingerprintOf for the full fingerprint (32 bytes) this PeerID is the
         *      prefix of.
         */
        fun fromNoisePublicKey(noisePublicKey: ByteArray): PeerID {
            require(noisePublicKey.size == ProtocolConstants.NOISE_KEY_SIZE) {
                "Noise public key must be ${ProtocolConstants.NOISE_KEY_SIZE} bytes"
            }
            return PeerID(fingerprintOf(noisePublicKey).copyOf(ProtocolConstants.PEER_ID_SIZE))
        }

        /** Full `SHA-256(noiseStaticPublic)` — 32 bytes. */
        fun fingerprintOf(noisePublicKey: ByteArray): ByteArray =
            PrimitivesProvider.sha256(noisePublicKey)
    }
}
