// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.relay

import com.neomambi.freedom.mesh.crypto.PrimitivesProvider
import com.neomambi.freedom.mesh.platform.Logger
import com.neomambi.freedom.mesh.protocol.BinaryProtocol
import com.neomambi.freedom.mesh.transport.Transport
import com.neomambi.freedom.mesh.transport.TransportFrame
import com.neomambi.freedom.mesh.util.toHexString
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Resolves `peer_id (8 bytes) → fingerprint (16 bytes)`. The host app
 * implements it, typically by querying the `PeerManager` (which knows the
 * announces) and, as a fallback, its stored contacts.
 *
 * If it cannot be resolved (unknown peer), it returns `null` and the packet is
 * not sent through the relay — only over BLE.
 */
fun interface FingerprintResolver {
    fun fingerprintFor(peerIdBytes: ByteArray): ByteArray?
}

/**
 * Adapter that exposes the [RelayClient] as a `Transport` so `MeshService`
 * consumes it just like BLE.
 *
 * Link model (linkIds):
 *  - There is only ONE virtual linkId: `LINK_ID` ("relay"). The
 *    `connectedLinks` stream contains it exactly while the relay is
 *    Connected.
 *  - Received frames are tagged with `linkId = LINK_ID` so MeshService can
 *    use `excludeLinkId` and not bounce the packet back to the same relay
 *    when relaying.
 *
 * Sending:
 *  - `broadcast(bytes)`: decodes the packet header; if it has a `recipientID`
 *    that resolves to a fingerprint → SEND to the relay. If it is a broadcast
 *    (no recipient) or does not resolve, it is skipped — the relay does not
 *    support multicast.
 *  - `sendTo(LINK_ID, bytes)`: equivalent to broadcast(bytes); we do not know
 *    which fingerprint is on the other side of the "link" because the relay is
 *    many-to-many.
 */
class RelayTransportAdapter(
    private val client: RelayClient,
    private val resolver: FingerprintResolver,
    private val scope: CoroutineScope,
) : Transport {

    private val _incoming = MutableSharedFlow<TransportFrame>(extraBufferCapacity = 256)
    override val incoming: SharedFlow<TransportFrame> = _incoming.asSharedFlow()

    private val _connectedLinks = MutableStateFlow<Set<String>>(emptySet())
    override val connectedLinks: StateFlow<Set<String>> = _connectedLinks.asStateFlow()

    init {
        // Subscribe to the client state to reflect it in connectedLinks.
        scope.launch {
            client.state.collect { st ->
                val online = st is RelayState.Connected
                _connectedLinks.value = if (online) setOf(LINK_ID) else emptySet()
            }
        }
        // Subscribe to inbound frames and push them to the mesh as TransportFrames.
        scope.launch {
            client.incoming.collect { inb ->
                // The linkId encodes the source fingerprint so the mesh can exclude it on
                // later relays, and for debugging.
                val linkId = LINK_ID_SRC_PREFIX + inb.srcFingerprint.toHexString()
                _incoming.tryEmit(TransportFrame(linkId, inb.payload))
                // Immediate mailbox ACK — the host app's local persistence is the real
                // delivery guarantee.
                client.ack(inb.msgId)
            }
        }
    }

    override suspend fun broadcast(bytes: ByteArray, excludeLinkId: String?) {
        // Do not forward to the relay a packet that CAME IN through the relay.
        if (excludeLinkId == LINK_ID || excludeLinkId?.startsWith(LINK_ID_SRC_PREFIX) == true) return
        forwardIfPossible(bytes)
    }

    override suspend fun sendTo(linkId: String, bytes: ByteArray): Boolean {
        if (linkId != LINK_ID && !linkId.startsWith(LINK_ID_SRC_PREFIX)) return false
        forwardIfPossible(bytes)
        return true
    }

    /**
     * Decodes the packet header to extract the recipientID, resolves the
     * fingerprint and sends it to the relay.
     */
    private suspend fun forwardIfPossible(bytes: ByteArray) {
        val packet = runCatching { BinaryProtocol.decode(bytes) }.getOrNull() ?: run {
            Logger.warn(TAG, "relay forward dropped: BitchatPacket decode failed (${bytes.size}B)")
            return
        }
        val recipient = packet.recipientID ?: run {
            // No recipient means broadcast — the relay does not support multicast.
            // Not an error, just information to correlate logs.
            Logger.info(TAG, "relay forward skipped: broadcast packet type=${packet.type}")
            return
        }
        val fp = resolver.fingerprintFor(recipient.bytes) ?: run {
            // No fingerprint → cannot route. The resolver already logs the details.
            return
        }
        Logger.info(
            TAG,
            "relay forward: type=${packet.type} dst_peer=${recipient.toHex()} dst_fp=${fp.toHexString().take(16)}… size=${bytes.size}B",
        )
        // Stable msgId based on the packetId — if the same packet travels over two
        // paths (BLE + relay) the server deduplicates it in its mailbox by primary
        // key (msg_id).
        val msgId = packet.packetId().copyOf(16)
        val ok = client.send(fp, msgId, bytes)
        if (!ok) Logger.warn(TAG, "client.send rejected (state != Connected)")
    }

    companion object {
        const val LINK_ID: String = "relay"
        /** Prefix of linkIds that encode the source fingerprint. */
        const val LINK_ID_SRC_PREFIX: String = "relay:"

        private const val TAG = "RelayTransportAdapter"

        /** Convention: `fingerprint = SHA-256(signing_pub)[0:16]` (16 bytes). */
        fun fingerprintOf(signingPub: ByteArray): ByteArray =
            PrimitivesProvider.sha256(signingPub).copyOf(16)
    }
}
