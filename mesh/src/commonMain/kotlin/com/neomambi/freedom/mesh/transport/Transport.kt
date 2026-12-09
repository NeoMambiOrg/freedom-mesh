// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.transport

import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow

/**
 * Abstraction of the physical transport (BLE, WebSocket relay, in-memory test).
 *
 * Design:
 *  - The transport does not know the mesh protocol — only bytes and links.
 *  - A "link" is a point-to-point connection with a nearby peer (on BLE: a
 *    GATT connection; in memory: a virtual node). [linkId] is opaque;
 *    `MeshService` learns the `linkId -> PeerID` mapping from received
 *    `ANNOUNCE`s.
 *  - `incoming` is a `SharedFlow` so several consumers (production +
 *    telemetry/debug) can subscribe without losing events.
 */
interface Transport {

    /** Stream of received frames. Each frame identifies its source link. */
    val incoming: SharedFlow<TransportFrame>

    /** IDs of directly connected links (changes as links come up/go down). */
    val connectedLinks: StateFlow<Set<String>>

    /**
     * Sends [bytes] to every connected link except [excludeLinkId] (typically the
     * link the original packet arrived on, when relaying).
     */
    suspend fun broadcast(bytes: ByteArray, excludeLinkId: String? = null)

    /**
     * Sends [bytes] to one link. Returns `true` if the link exists and the send was
     * accepted; `false` if the link is no longer connected.
     */
    suspend fun sendTo(linkId: String, bytes: ByteArray): Boolean
}

/** Frame received from the transport. */
data class TransportFrame(val linkId: String, val bytes: ByteArray) {
    override fun equals(other: Any?): Boolean =
        other is TransportFrame && linkId == other.linkId && bytes.contentEquals(other.bytes)
    override fun hashCode(): Int = linkId.hashCode() * 31 + bytes.contentHashCode()
}
