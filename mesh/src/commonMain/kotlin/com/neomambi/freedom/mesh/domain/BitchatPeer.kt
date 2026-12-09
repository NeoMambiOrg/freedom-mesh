// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.domain

import kotlinx.datetime.Instant

/** Connection state of a peer on the mesh. */
enum class ConnectionState {
    DIRECT_BLE,
    RELAYED,
    OFFLINE,
}

/** Social trust assigned by the local user. */
enum class TrustLevel { UNKNOWN, CASUAL, TRUSTED, VERIFIED }

/** Noise handshake state for a peer. */
sealed class LazyHandshakeState {
    data object None : LazyHandshakeState()
    data object Queued : LazyHandshakeState()
    data class Handshaking(val started: Instant) : LazyHandshakeState()
    data class Established(val since: Instant) : LazyHandshakeState()
    data class Failed(val reason: String, val at: Instant) : LazyHandshakeState()
}

/**
 * View of a peer built from its PeerID + last ANNOUNCE + social state + Noise
 * session state. This is the model the UI consumes.
 */
data class BitchatPeer(
    val peerID: PeerID,
    val fingerprint: String? = null,
    val nickname: String? = null,
    val noisePublicKey: ByteArray? = null,
    val signingPublicKey: ByteArray? = null,
    val firstSeen: Instant,
    val lastSeen: Instant,
    val isConnectedDirectly: Boolean = false,
    val isReachable: Boolean = false,
    val connectionState: ConnectionState = ConnectionState.OFFLINE,
    val hopDistance: Int? = null,
    val isFavorite: Boolean = false,
    val isVerified: Boolean = false,
    val isBlocked: Boolean = false,
    val trustLevel: TrustLevel = TrustLevel.UNKNOWN,
    val noiseSessionState: LazyHandshakeState = LazyHandshakeState.None,
) {
    override fun equals(other: Any?): Boolean = other is BitchatPeer && peerID.toHex() == other.peerID.toHex()
    override fun hashCode(): Int = peerID.toHex().hashCode()

    /** Readable nickname or, failing that, a short PeerID prefix. */
    fun displayName(): String = nickname?.takeIf { it.isNotBlank() } ?: peerID.toHex().take(8)
}
