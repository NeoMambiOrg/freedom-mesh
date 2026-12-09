// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.identity

import com.neomambi.freedom.mesh.crypto.PrimitivesProvider
import com.neomambi.freedom.mesh.domain.PeerID
import com.neomambi.freedom.mesh.protocol.ProtocolConstants
import com.neomambi.freedom.mesh.util.toHexString

/**
 * Persistent cryptographic identity of the device.
 *
 *  - [noiseStaticPrivate] (32 bytes): X25519 private key.
 *  - [signingPrivateSeed] (32 bytes): Ed25519 seed used to sign ANNOUNCEs/LEAVEs.
 *  - [noiseStaticPublic] (32 bytes): derived from [noiseStaticPrivate].
 *  - [signingPublic] (32 bytes): derived from [signingPrivateSeed].
 *  - [fingerprint]: `SHA-256(noiseStaticPublic)` in hex (64 chars).
 *  - [peerID]: first 8 bytes (= 16 hex chars) of [fingerprint].
 *
 * **Canonical (verifiable) derivation.** The fingerprint and the PeerID are
 * derived from the **public** Noise key, not the private one. This lets any
 * receiver recompute our PeerID from the ANNOUNCE and check that the packet's
 * `senderID` is not spoofed (see [PeerID.fromNoisePublicKey]).
 *
 * Earlier versions computed the fingerprint over `noiseStaticPrivate`, which
 * made that check impossible: a receiver cannot derive anything from a key it
 * by definition does not know. The change alters the PeerID of existing
 * installations; [LegacyIdentity] keeps the old derivation so an app's data
 * migration can re-index conversations and verified contacts instead of
 * losing them.
 */
data class DeviceIdentity(
    val noiseStaticPrivate: ByteArray,
    val signingPrivateSeed: ByteArray,
) {
    init {
        require(noiseStaticPrivate.size == ProtocolConstants.NOISE_KEY_SIZE) {
            "noiseStaticPrivate must be ${ProtocolConstants.NOISE_KEY_SIZE} bytes"
        }
        require(signingPrivateSeed.size == ProtocolConstants.ED25519_KEY_SIZE) {
            "signingPrivateSeed must be ${ProtocolConstants.ED25519_KEY_SIZE} bytes"
        }
    }

    /** X25519 public key derived from [noiseStaticPrivate]. */
    val noiseStaticPublic: ByteArray by lazy {
        PrimitivesProvider.x25519PublicKeyFromPrivate(noiseStaticPrivate)
    }

    /** Ed25519 public key derived from [signingPrivateSeed]. */
    val signingPublic: ByteArray by lazy {
        PrimitivesProvider.ed25519PublicKeyFromSeed(signingPrivateSeed)
    }

    /** `SHA-256(noiseStaticPublic)` in hex — the fingerprint shown to the user. */
    val fingerprint: String by lazy {
        PeerID.fingerprintOf(noiseStaticPublic).toHexString()
    }

    /** PeerID = first 8 bytes of the fingerprint. Any peer can derive it. */
    val peerID: PeerID by lazy { PeerID.fromNoisePublicKey(noiseStaticPublic) }

    override fun equals(other: Any?): Boolean = other is DeviceIdentity &&
        noiseStaticPrivate.contentEquals(other.noiseStaticPrivate) &&
        signingPrivateSeed.contentEquals(other.signingPrivateSeed)

    override fun hashCode(): Int =
        noiseStaticPrivate.contentHashCode() * 31 + signingPrivateSeed.contentHashCode()

    override fun toString(): String = "DeviceIdentity(peerID=$peerID)"

    companion object {
        /** Generates a new identity from cryptographically secure random material. */
        fun generate(): DeviceIdentity = DeviceIdentity(
            noiseStaticPrivate = PrimitivesProvider.secureRandom(ProtocolConstants.NOISE_KEY_SIZE),
            signingPrivateSeed = PrimitivesProvider.secureRandom(ProtocolConstants.ED25519_KEY_SIZE),
        )
    }
}

/**
 * Identity derivation used **before** the switch to the public key.
 *
 * It only exists so an app's data migration can compute the old PeerID of our
 * own identity and re-index local data. It must never be used on a network
 * path.
 */
object LegacyIdentity {

    /** Historical fingerprint: `SHA-256(noiseStaticPrivate)`. */
    fun fingerprint(noiseStaticPrivate: ByteArray): String =
        PrimitivesProvider.sha256(noiseStaticPrivate).toHexString()

    /** Historical PeerID: first 8 bytes of [fingerprint]. */
    fun peerId(noiseStaticPrivate: ByteArray): PeerID =
        PeerID(PrimitivesProvider.sha256(noiseStaticPrivate).copyOf(ProtocolConstants.PEER_ID_SIZE))
}
