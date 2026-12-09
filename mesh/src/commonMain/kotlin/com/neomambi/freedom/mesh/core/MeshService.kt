// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.core

import com.neomambi.freedom.mesh.crypto.KeyPair
import com.neomambi.freedom.mesh.crypto.noise.NoiseSession
import com.neomambi.freedom.mesh.crypto.noise.NoiseSessionManager
import com.neomambi.freedom.mesh.domain.PeerID
import com.neomambi.freedom.mesh.platform.FileSystemAccess
import com.neomambi.freedom.mesh.platform.Logger
import com.neomambi.freedom.mesh.protocol.BinaryProtocol
import com.neomambi.freedom.mesh.protocol.BitchatPacket
import com.neomambi.freedom.mesh.protocol.FragmentManager
import com.neomambi.freedom.mesh.protocol.MessageType
import com.neomambi.freedom.mesh.protocol.PacketSigning
import com.neomambi.freedom.mesh.protocol.ProtocolConstants
import com.neomambi.freedom.mesh.protocol.packets.AnnouncementPacket
import com.neomambi.freedom.mesh.protocol.packets.BitchatFilePacket
import com.neomambi.freedom.mesh.protocol.packets.FragmentPayload
import com.neomambi.freedom.mesh.protocol.packets.NoisePayload
import com.neomambi.freedom.mesh.protocol.packets.PrivateMessagePacket
import com.neomambi.freedom.mesh.sync.GcsFilter
import com.neomambi.freedom.mesh.sync.RequestSyncPayload
import com.neomambi.freedom.mesh.transport.Transport
import com.neomambi.freedom.mesh.transport.TransportFrame
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

private const val LOG_TAG = "MeshService"
private const val MAX_BUFFERED_ENCRYPTED = 16
private const val BUFFERED_ENCRYPTED_TTL_MS = 30_000L

/**
 * Cap on *distinct peers* with packets in the pre-handshake buffer.
 *
 * [MAX_BUFFERED_ENCRYPTED] bounds each peer's queue, but the map key is the
 * packet's `senderID`, which the sender chooses: without this second cap,
 * spraying the mesh with random senderIDs grows the map without bound. 64
 * peers mid-handshake at once is plenty for a real BLE mesh.
 */
private const val MAX_PENDING_ENCRYPTED_PEERS = 64

/**
 * Minimum size of a valid Noise XX msg2 (`<- e, ee, s, es`):
 * E (32) + encrypted S (32 + 16 AEAD tag) = 80 bytes. Any `NOISE_HANDSHAKE`
 * payload shorter than this is assumed to be a collision (an incoming msg1).
 */
private const val NOISE_MSG2_MIN_SIZE = 80

/**
 * Spacing between the packets of a REQUEST_SYNC response. Without it, an
 * empty filter made us dump up to 256 KiB of cache onto the link at once
 * (bitchat-android 17c1d102 uses the same 20 ms).
 */
internal const val SYNC_RESPONSE_PACING_MS = 20L

/** Sync responses in flight at once, across all links. */
internal const val MAX_CONCURRENT_SYNC_RESPONSES = 4

private fun lexCompare(a: ByteArray, b: ByteArray): Int {
    val n = minOf(a.size, b.size)
    for (i in 0 until n) {
        val ai = a[i].toInt() and 0xFF
        val bi = b[i].toInt() and 0xFF
        if (ai != bi) return ai - bi
    }
    return a.size - b.size
}

/**
 * A received and decoded message, ready for the UI.
 *
 *  - [isPrivate]:    `true` if the packet was addressed to our PeerID.
 *  - [isEncrypted]:  `true` if it arrived encrypted with Noise (real E2E privacy).
 *  - [isOwnEcho]:    `true` for the local echo emitted when we send a message.
 *  - [messageId]:    UUID when present (only on private Noise messages).
 */
data class IncomingChatMessage(
    val sender: PeerID,
    val nickname: String?,
    val content: String,
    val isPrivate: Boolean,
    val isEncrypted: Boolean,
    val timestampMs: Long,
    val isOwnEcho: Boolean = false,
    val messageId: String? = null,
    /** Attachment, if the message is a FILE_TRANSFER. `content` holds the `fileName` or MIME type for the UI. */
    val attachment: ReceivedAttachment? = null,
)

/**
 * A received attachment. The bytes are already stored at [localPath] (a local
 * path managed by [FileSystemAccess]); the consumer reads them from there.
 */
data class ReceivedAttachment(
    val fileName: String,
    val mimeType: String,
    val sizeBytes: Long,
    val localPath: String,
)

/**
 * Delivery or read confirmation received from a peer. Mapped from
 * [com.neomambi.freedom.mesh.protocol.packets.NoisePayload.Type.DELIVERED] and
 * [com.neomambi.freedom.mesh.protocol.packets.NoisePayload.Type.READ_RECEIPT].
 */
data class DeliveryAck(
    val from: PeerID,
    val messageId: String,
    val kind: Kind,
) {
    enum class Kind { DELIVERED, READ }
}

/**
 * Thrown by [MeshService.sendFile] when the content exceeds the defensive cap
 * [ProtocolConstants.MAX_FILE_TRANSFER_BYTES]. The UI should ask the user to
 * pick a smaller file.
 */
class FileTooLargeException(val sizeBytes: Int, val maxBytes: Int) :
    IllegalArgumentException("File too large: $sizeBytes bytes (max $maxBytes)")

/**
 * Mesh orchestrator. Wires together the transport, deduplication, relaying,
 * peer tracking, the announcement loop, fragmentation, store-and-forward,
 * GCS gossip sync and Noise sessions.
 *
 * Noise collisions (both sides initiate a handshake at the same time) are
 * resolved with a deterministic tie-breaker on the PeerIDs; see
 * [handleNoiseHandshake].
 */
class MeshService(
    private val transport: Transport,
    private val deduplicator: MessageDeduplicator,
    private val recentPackets: RecentPacketStore,
    private val peerManager: PeerManager,
    private val relayPolicy: RelayPolicy,
    private val noiseSessions: NoiseSessionManager,
    private val fragmentManager: FragmentManager,
    private val storeAndForward: StoreAndForwardCache,
    private val fileSystem: FileSystemAccess,
    private val nowMs: () -> Long,
    private val scope: CoroutineScope,
    myPeerId: PeerID,
    private val myNickname: () -> String,
    /** Nickname announced when [myNickname] is blank. */
    private val fallbackNickname: String = "Anonymous",
    myNoisePublicKey: ByteArray,
    mySigningPublicKey: ByteArray,
    /**
     * 32-byte Ed25519 seed used to sign ANNOUNCE and LEAVE. If it returns `null`
     * we cannot emit verifiable control packets: the rest of the mesh would reject
     * them, so we do not emit them at all.
     */
    private val mySigningPrivateSeed: () -> ByteArray?,
    /**
     * Returns the static X25519 key pair used by Noise. If it returns `null`,
     * private messages are sent **in plaintext** with a log warning.
     */
    private val myNoiseStaticKeyPair: () -> KeyPair?,
    /** Optional hook for mesh statistics counters. Null in tests. */
    private val statsBumper: StatsBumper = StatsBumper.NoOp,
    private val randomUuid: () -> String,
) {

    /**
     * The identity we currently emit with. It is a single value so that a
     * [rebindIdentity] never leaves the PeerID / public keys trio half-updated for
     * a concurrent reader in the ingestion path.
     */
    private class OwnIdentity(val peerId: PeerID, val noisePublicKey: ByteArray, val signingPublicKey: ByteArray)

    @kotlin.concurrent.Volatile
    private var own = OwnIdentity(myPeerId, myNoisePublicKey.copyOf(), mySigningPublicKey.copyOf())

    private val myPeerId: PeerID get() = own.peerId
    private val myNoisePublicKey: ByteArray get() = own.noisePublicKey
    private val mySigningPublicKey: ByteArray get() = own.signingPublicKey

    /** PeerID this instance is emitting with right now. */
    val currentPeerId: PeerID get() = own.peerId

    /**
     * Starts emitting with a new identity after an identity reset, without
     * recreating the service (the UI and the ingestor stay subscribed to their
     * flows).
     *
     * Noise sessions and pending ciphertexts are dropped: they were bound to the
     * previous static key and no peer can keep using them with the new one. The
     * caller must send the old identity's LEAVE with [announceLeave] *before*
     * changing the signing keys, because the seed is read live.
     */
    fun rebindIdentity(peerId: PeerID, noisePublicKey: ByteArray, signingPublicKey: ByteArray) {
        own = OwnIdentity(peerId, noisePublicKey.copyOf(), signingPublicKey.copyOf())
        noiseSessions.clear()
        pendingEncrypted.clear()
    }

    private val _incomingChat = MutableSharedFlow<IncomingChatMessage>(extraBufferCapacity = 256)
    val incomingChat: SharedFlow<IncomingChatMessage> = _incomingChat.asSharedFlow()

    /** Delivery/read acks received from peers. Consumed by the persistence layer. */
    private val _deliveryAcks = MutableSharedFlow<DeliveryAck>(extraBufferCapacity = 128)
    val deliveryAcks: SharedFlow<DeliveryAck> = _deliveryAcks.asSharedFlow()

    val peers: StateFlow<Map<PeerID, PeerManager.KnownPeer>> get() = peerManager.peers

    private var ingestJob: Job? = null
    private var announceJob: Job? = null
    private var disconnectJob: Job? = null
    private var gossipJob: Job? = null
    private var maintenanceJob: Job? = null

    /**
     * REQUEST_SYNC response in progress per link, guarded by [syncResponsesMutex]
     * (ingestion and [stop] run in different coroutines). A finished job is
     * pruned on the next request.
     */
    private val syncResponses = mutableMapOf<String, Job>()
    private val syncResponsesMutex = Mutex()

    /**
     * Buffer of NOISE_ENCRYPTED packets that arrived *before* the local Noise
     * session became `Established`. This typically happens cross-platform
     * (iOS↔Android) when the initiator sends msg3+CIPHERTEXT together and the
     * responder processes the ciphertext before finishing its handshake. It is
     * drained automatically as soon as the handshake completes for that peer.
     *
     * Defensive cap: up to [MAX_BUFFERED_ENCRYPTED] packets per peer, timestamped
     * for periodic cleanup if the handshake never arrives.
     */
    private val pendingEncrypted = mutableMapOf<PeerID, MutableList<BufferedEncrypted>>()

    private data class BufferedEncrypted(val packet: BitchatPacket, val arrivedAtMs: Long)

    /**
     * Starts the loops. In production the periodic loops are on by default;
     * tests pass `0L` to avoid endless loops with `advanceUntilIdle()`.
     */
    fun start(
        periodicAnnounceMs: Long = ProtocolConstants.ANNOUNCE_MIN_INTERVAL_MS,
        periodicGossipMs: Long = ProtocolConstants.GOSSIP_SYNC_INTERVAL_MS,
        periodicMaintenanceMs: Long = ProtocolConstants.MAINTENANCE_INTERVAL_MS,
    ) {
        if (ingestJob != null) return
        ingestJob = scope.launch {
            transport.incoming.collect { frame -> handleIncoming(frame) }
        }
        disconnectJob = scope.launch {
            var previous = transport.connectedLinks.value
            transport.connectedLinks.collect { current ->
                val gone = previous - current
                if (gone.isNotEmpty()) {
                    // Any direct link going down: clear ALL Noise sessions and pendingEncrypted
                    // buffers.
                    //
                    // We used to filter on `peer.directLinkId == linkId`, but that condition is
                    // fragile:
                    //  - A peer can have two physical links to us (one as central, one as
                    //    peripheral); `directLinkId` only keeps the one from the last announce.
                    //    If the first link dies, `directLinkId` becomes null and, when the second
                    //    one dies, the filter no longer matches and the session survives.
                    //  - If the peer's last announce arrived through a relay (TTL<DEFAULT),
                    //    `directLinkId` is null even though we had a direct link to it.
                    //
                    // The symptom: the peer reset its AEAD keys (mesh toggle, reinstall, etc.)
                    // but our local state still believes `isEstablished`. We send
                    // NOISE_ENCRYPTED with stale keys, the peer cannot decrypt, silent drop. The
                    // UI marks FAILED after 30 s and "retry" does not recover either, because the
                    // session still looks healthy. It only heals when the peer sends a fresh
                    // msg1, which triggers the reset in `handleNoiseHandshake`.
                    //
                    // In larger meshes this can cause an unnecessary re-handshake for peers that
                    // are reachable through another link; the cost is ~1 s of fresh handshake
                    // and only on rare disconnect events. Acceptable to guarantee correctness.
                    noiseSessions.clear()
                    pendingEncrypted.clear()
                    for (linkId in gone) {
                        peerManager.observeLinkDisconnected(linkId)
                    }
                }
                val added = current - previous
                if (added.isNotEmpty()) {
                    // New BLE link: announce and request sync right away so the other side sees
                    // us without waiting for the next periodic run (30 s). The recipient
                    // deduplicates if it already knows us; the cost is one packet.
                    runCatching { announceSelf() }
                        .onFailure { Logger.warn(LOG_TAG, "announce on connect failed: ${it.message}") }
                    runCatching { broadcastSyncRequest() }
                        .onFailure { Logger.warn(LOG_TAG, "sync on connect failed: ${it.message}") }
                }
                previous = current
            }
        }
        if (periodicAnnounceMs > 0L) {
            announceJob = scope.launch {
                while (isActive) {
                    delay(periodicAnnounceMs)
                    announceSelf()
                }
            }
        }
        if (periodicGossipMs > 0L) {
            gossipJob = scope.launch {
                while (isActive) {
                    delay(periodicGossipMs)
                    runCatching { broadcastSyncRequest() }
                        .onFailure { Logger.warn(LOG_TAG, "gossip sync failed: ${it.message}") }
                }
            }
        }
        if (periodicMaintenanceMs > 0L) {
            maintenanceJob = scope.launch {
                while (isActive) {
                    delay(periodicMaintenanceMs)
                    runCatching { fragmentManager.cleanup() }
                    runCatching { storeAndForward.cleanup() }
                    peerManager.expireInactive(ProtocolConstants.INACTIVITY_TIMEOUT_MS)
                    pruneStalePendingEncrypted()
                }
            }
        }
    }

    suspend fun stop() {
        // Before tearing everything down, broadcast a LEAVE so peers that can see us
        // drop us from their map at once (through `peerManager.observeLeave` on the
        // other side) instead of waiting for the `INACTIVITY_TIMEOUT_MS` grace
        // period. If the send fails (BLE already dead, etc.) we keep tearing down —
        // the other side's timeout is the safety net.
        runCatching { announceLeave() }
            .onFailure { Logger.warn(LOG_TAG, "leave broadcast failed: ${it.message}") }
        ingestJob?.cancel(); ingestJob = null
        announceJob?.cancel(); announceJob = null
        disconnectJob?.cancel(); disconnectJob = null
        gossipJob?.cancel(); gossipJob = null
        maintenanceJob?.cancel(); maintenanceJob = null
        syncResponsesMutex.withLock {
            syncResponses.values.forEach { it.cancel() }
            syncResponses.clear()
        }
        // NOTE: `pendingEncrypted` and `noiseSessions` are NOT cleared here.
        //
        // Noise keys live in memory. Wiping them when the mesh is switched off loses
        // the ability to decrypt packets a node cached for us while we were offline.
        // Typical case that used to break:
        //   1. A and B establish session K1.
        //   2. B turns BT off → mesh.stop() → K1 wiped on B → B has no keys.
        //   3. A sends a message, A's K1 encrypts it, a node caches it.
        //   4. B turns BT back on → mesh.start() → B still has no K1.
        //   5. The node drains the packet to B → B cannot decrypt (silent drop).
        //
        // By keeping the keys, B holds K1 across the toggle and can decrypt the
        // cached packet when it reconnects. The node only forwards opaque bytes —
        // that is the whole point of an E2E mesh.
        //
        // Edge cases covered elsewhere:
        //   - Process killed (volatile memory): the session is genuinely lost. The
        //     next `sendPrivate` sees isNone and starts a fresh handshake. Case A in
        //     `handleNoiseHandshake` resets the remote session when it receives a
        //     msg1 against an Established session.
        //   - Nonce desynchronisation (Poly1305 mismatch): `decryptAndDispatch`
        //     already detects it, resets locally and triggers an automatic
        //     re-handshake.
        // Clear the `directLinkId`s so the UI does not show peers as "direct
        // connection" until the next real announce. Without this, after switching
        // the mesh off and on, peers appear "instantly" in the nearby list even
        // though BLE has not rediscovered anyone yet — misleading a user who types
        // and whose messages would be buffered.
        val snapshot = peerManager.peers.value.values.toList()
        for (peer in snapshot) {
            peer.directLinkId?.let { peerManager.observeLinkDisconnected(it) }
        }
    }

    private fun pruneStalePendingEncrypted() {
        val cutoff = nowMs() - BUFFERED_ENCRYPTED_TTL_MS
        val it = pendingEncrypted.entries.iterator()
        while (it.hasNext()) {
            val (_, list) = it.next()
            list.removeAll { it.arrivedAtMs < cutoff }
            if (list.isEmpty()) it.remove()
        }
    }

    suspend fun announceSelf() {
        val announcement = AnnouncementPacket(
            nickname = myNickname().ifBlank { fallbackNickname },
            noisePublicKey = myNoisePublicKey,
            signingPublicKey = mySigningPublicKey,
            capabilities = AnnouncementPacket.CAP_SIGNED_PUBLIC,
        )
        val packet = BitchatPacket.broadcast(
            type = MessageType.ANNOUNCE,
            senderID = myPeerId,
            payload = announcement.encode(),
            ttl = ProtocolConstants.DEFAULT_TTL,
            timestampMs = nowMs(),
        )
        val signed = signControlPacket(packet) ?: return
        deduplicator.shouldDrop(signed.packetId())
        sendOnWire(signed)
    }

    /**
     * Signs a control packet. Returns `null` — and nothing is emitted — when we
     * have no signing seed: every receiver would discard an ANNOUNCE or LEAVE
     * without a valid signature, so emitting it would only waste airtime and hide
     * the real problem.
     */
    private fun signControlPacket(packet: BitchatPacket): BitchatPacket? {
        val seed = mySigningPrivateSeed()
        if (seed == null) {
            Logger.warn(
                LOG_TAG,
                "no signing seed; ${packet.type} is not emitted (peers would reject it)",
            )
            return null
        }
        return runCatching { PacketSigning.sign(packet, seed) }
            .onFailure { Logger.warn(LOG_TAG, "signing ${packet.type} failed: ${it.message}") }
            .getOrNull()
    }

    /**
     * Signs a plaintext MESSAGE or FILE_TRANSFER so receivers can check that the
     * owner of the `senderID` emitted it (see [isContentSenderAuthentic]). Without
     * a signing seed it is sent as is: that is what every earlier version did, and
     * receivers accept it as long as we have not announced
     * [AnnouncementPacket.CAP_SIGNED_PUBLIC], which [announceSelf] only does when
     * it can also sign.
     */
    private fun signContentPacket(packet: BitchatPacket): BitchatPacket {
        val seed = mySigningPrivateSeed() ?: return packet
        return runCatching { PacketSigning.sign(packet, seed) }
            .onFailure { Logger.warn(LOG_TAG, "signing ${packet.type} failed: ${it.message}") }
            .getOrDefault(packet)
    }

    /**
     * Decides whether a plaintext MESSAGE or FILE_TRANSFER really comes from its
     * `senderID`. Nothing used to be checked: anyone in range could post to the
     * public chat, or send an unencrypted message, with someone else's PeerID and
     * nickname.
     *
     *  - Signed, with a pinned key for the sender: the signature must verify.
     *  - Unsigned: accepted only if the sender did not announce
     *    [AnnouncementPacket.CAP_SIGNED_PUBLIC], i.e. it is a client older than
     *    this version. A sender that announced it always signs, so an unsigned
     *    packet from it is an impersonation.
     *  - Unknown sender (no recent ANNOUNCE): there is nothing to check against
     *    and it is accepted, as before.
     */
    private fun isContentSenderAuthentic(packet: BitchatPacket): Boolean {
        val known = peerManager.peers.value[packet.senderID] ?: return true
        return if (packet.signature != null) {
            val key = known.signingPublicKey ?: return true
            PacketSigning.verify(packet, key)
        } else {
            known.capabilities and AnnouncementPacket.CAP_SIGNED_PUBLIC == 0
        }
    }

    /**
     * LEAVE broadcast: tells the other peers that we are leaving the mesh. The
     * receiver handles it in [PeerManager.observeLeave] and removes us from its
     * map at once. The payload is empty — the packet's `senderID` already
     * identifies who is leaving. TTL = DEFAULT so it also travels multi-hop (peers
     * that only saw us through a relay drop us too).
     */
    suspend fun announceLeave() {
        val packet = BitchatPacket.broadcast(
            type = MessageType.LEAVE,
            senderID = myPeerId,
            payload = ByteArray(0),
            ttl = ProtocolConstants.DEFAULT_TTL,
            timestampMs = nowMs(),
        )
        val signed = signControlPacket(packet) ?: return
        deduplicator.shouldDrop(signed.packetId())
        sendOnWire(signed)
    }

    /**
     * Single exit point towards the transport. If the encoded packet exceeds
     * [ProtocolConstants.FRAGMENT_THRESHOLD], it is split automatically with
     * [FragmentManager] and emitted as N `MessageType.FRAGMENT` packets.
     *
     * Each fragment inherits `senderID`, `recipientID` (if any) and `ttl` from the
     * original. Reassembly happens at the receiver; relay nodes treat each
     * fragment as an independent packet.
     */
    private suspend fun sendOnWire(packet: BitchatPacket) {
        val wire = BinaryProtocol.encode(packet)
        if (wire.size <= ProtocolConstants.FRAGMENT_THRESHOLD) {
            transport.broadcast(wire)
            statsBumper.packetSent(wire.size)
            return
        }
        // Fragment
        val fragments = fragmentManager.fragment(packet, wireSizeForLayer = ProtocolConstants.FRAGMENT_THRESHOLD)
        for (frag in fragments) {
            val fragmentPacket = if (packet.hasRecipient) {
                BitchatPacket.directed(
                    type = MessageType.FRAGMENT,
                    senderID = myPeerId,
                    recipientID = packet.recipientID!!,
                    payload = frag.encode(),
                    ttl = packet.ttl,
                    timestampMs = packet.timestampMs,
                )
            } else {
                BitchatPacket.broadcast(
                    type = MessageType.FRAGMENT,
                    senderID = myPeerId,
                    payload = frag.encode(),
                    ttl = packet.ttl,
                    timestampMs = packet.timestampMs,
                )
            }
            // Mark the fragment's packetId as seen so the relay loopback does not process
            // it again.
            deduplicator.shouldDrop(fragmentPacket.packetId())
            val fragWire = BinaryProtocol.encode(fragmentPacket)
            transport.broadcast(fragWire)
            statsBumper.packetSent(fragWire.size)
        }
    }

    suspend fun sendBroadcast(content: String) {
        val packet = signContentPacket(
            BitchatPacket.broadcast(
                type = MessageType.MESSAGE,
                senderID = myPeerId,
                payload = content.encodeToByteArray(),
                ttl = ProtocolConstants.DEFAULT_TTL,
                timestampMs = nowMs(),
            )
        )
        deduplicator.shouldDrop(packet.packetId())
        recentPackets.add(packet.packetId(), BinaryProtocol.encode(packet))
        sendOnWire(packet)
        echoLocally(content, packet.timestampMs, isPrivate = false, isEncrypted = false, messageId = null)
    }

    /**
     * Sends an attachment (voice note, image, file). If [to] is null → public
     * broadcast (MessageType.FILE_TRANSFER). If [to] is set and Noise is
     * available → E2E encrypted through NoisePayload(FILE_TRANSFER).
     *
     * On success it emits a local echo on [incomingChat] with `attachment`. If it
     * exceeds the MTU, automatic fragmentation splits it for BLE.
     */
    suspend fun sendFile(
        to: PeerID?,
        fileName: String,
        mimeType: String,
        content: ByteArray,
        messageId: String? = null,
    ) {
        if (content.size > ProtocolConstants.MAX_FILE_TRANSFER_BYTES) {
            throw FileTooLargeException(content.size, ProtocolConstants.MAX_FILE_TRANSFER_BYTES)
        }
        require(content.size <= 0xFFFFFFFFL) { "File too large for protocol (max 4 GiB)" }
        @Suppress("NAME_SHADOWING")
        val messageId = messageId ?: randomUuid()
        // Embed the messageId in the wire format. The receiver reads it from TLV 0x05
        // and uses it as the id in its store — so a resend with the same id replaces
        // the existing row instead of duplicating it.
        val filePacket = BitchatFilePacket(
            fileName = fileName,
            mimeType = mimeType,
            sizeBytes = content.size.toLong(),
            content = content,
            messageId = messageId,
        )
        val packetBytes = filePacket.encode()

        if (to == null) {
            // Plaintext broadcast
            val packet = signContentPacket(
                BitchatPacket.broadcast(
                    type = MessageType.FILE_TRANSFER,
                    senderID = myPeerId,
                    payload = packetBytes,
                    ttl = ProtocolConstants.DEFAULT_TTL,
                    timestampMs = nowMs(),
                )
            )
            deduplicator.shouldDrop(packet.packetId())
            recentPackets.add(packet.packetId(), BinaryProtocol.encode(packet))
            sendOnWire(packet)
            echoFileLocally(fileName, mimeType, content.size.toLong(), packet.timestampMs,
                isPrivate = false, isEncrypted = false, messageId = messageId, localPath = null)
            return
        }

        val noiseKp = myNoiseStaticKeyPair()
        if (noiseKp == null) {
            // Direct plaintext fallback
            Logger.warn(LOG_TAG, "Noise unavailable; sending FILE_TRANSFER directed in plaintext")
            val packet = signContentPacket(
                BitchatPacket.directed(
                    type = MessageType.FILE_TRANSFER,
                    senderID = myPeerId,
                    recipientID = to,
                    payload = packetBytes,
                    ttl = ProtocolConstants.DEFAULT_TTL,
                    timestampMs = nowMs(),
                )
            )
            deduplicator.shouldDrop(packet.packetId())
            sendOnWire(packet)
            echoFileLocally(fileName, mimeType, content.size.toLong(), packet.timestampMs,
                isPrivate = true, isEncrypted = false, messageId = messageId, localPath = null)
            return
        }

        // Encrypted private: NoisePayload(FILE_TRANSFER) → encrypt → NOISE_ENCRYPTED
        val noisePayload = NoisePayload(NoisePayload.Type.FILE_TRANSFER, packetBytes).encode()
        val session = noiseSessions.getOrCreate(to)
        when {
            session.isEstablished -> sendEncryptedPayload(session, to, noisePayload)
            session.isHandshaking -> session.queuePending(noisePayload)
            session.isNone -> {
                val msg1 = session.initiate()
                session.queuePending(noisePayload)
                sendHandshakeMessage(to, msg1)
            }
            session.hasFailed -> {
                noiseSessions.remove(to)
                val fresh = noiseSessions.getOrCreate(to)
                val msg1 = fresh.initiate()
                fresh.queuePending(noisePayload)
                sendHandshakeMessage(to, msg1)
            }
        }
        echoFileLocally(fileName, mimeType, content.size.toLong(), nowMs(),
            isPrivate = true, isEncrypted = true, messageId = messageId, localPath = null)
    }

    /**
     * Sends a private message to [to]. If Noise is available (local X25519 key
     * pair) the content is E2E encrypted through a Noise XX session; otherwise it
     * is sent in plaintext with a `Logger.warn`.
     */
    /**
     * Sends a private message. The caller may pass [messageId] to keep a stable
     * id between the locally persisted entry and the echo emitted by this
     * function (so the UI deduplicates by id). If null, one is generated.
     */
    /**
     * Deletes the Noise session (and any pending ciphertext buffer) with [peer].
     * Meant for the "retry" flow in the UI.
     *
     * **Why it always deletes, even when the session looks `Established`**: the
     * user taps retry because the previous send failed, which means one of these
     * is happening:
     *   1. The session is stuck in `Initiating` (msg1 was lost earlier).
     *   2. The session is `Established` locally but the peer reset its AEAD keys
     *      (mesh toggle, reinstall, app crash) and we did not notice the
     *      disconnect in time. `NOISE_ENCRYPTED` with stale keys will never
     *      decrypt and it only heals when the peer sends its own msg1.
     *   3. The session is `Failed` (the previous handshake errored).
     *
     * In every case the right thing is to force a fresh handshake. The cost of a
     * re-handshake on a false positive (transient BLE flake with a session that is
     * actually alive) is ~1 s, irrelevant next to a message that never arrives.
     *
     * The peer deduplicates by messageId, so there is no risk of double delivery
     * if the session was in fact healthy.
     */
    fun resetSessionForRetry(peer: PeerID) {
        val s = noiseSessions.get(peer) ?: return
        Logger.info(LOG_TAG, "resetSessionForRetry: clearing Noise session with $peer (was ${sessionStateName(s)})")
        noiseSessions.remove(peer)
        pendingEncrypted.remove(peer)
    }

    private fun sessionStateName(s: com.neomambi.freedom.mesh.crypto.noise.NoiseSession): String = when {
        s.isEstablished -> "Established"
        s.isInitiating -> "Initiating"
        s.isResponding -> "Responding"
        s.hasFailed -> "Failed"
        else -> "None"
    }

    /**
     * Sends a private message.
     * [originalTimestampMs] travels inside the Noise payload (not in the outer
     * BitchatPacket). The receiver uses it to order the message in the chat. For
     * fresh sends pass `nowMs()` (same as the outer one). For manual resends pass
     * the original timestamp of the failed message so the receiver places it in
     * its chronological position, not at the end.
     */
    suspend fun sendPrivate(
        to: PeerID,
        content: String,
        messageId: String? = null,
        originalTimestampMs: Long? = null,
    ) {
        val id = messageId ?: randomUuid()
        val noiseKp = myNoiseStaticKeyPair()
        if (noiseKp == null) {
            Logger.warn(LOG_TAG, "Noise unavailable on this platform; sending private message in PLAINTEXT")
            sendPrivatePlaintext(to, content, id)
            return
        }
        sendPrivateEncrypted(to, content, id, originalTimestampMs)
    }

    private suspend fun sendPrivatePlaintext(to: PeerID, content: String, messageId: String) {
        val packet = signContentPacket(
            BitchatPacket.directed(
                type = MessageType.MESSAGE,
                senderID = myPeerId,
                recipientID = to,
                payload = content.encodeToByteArray(),
                ttl = ProtocolConstants.DEFAULT_TTL,
                timestampMs = nowMs(),
            )
        )
        deduplicator.shouldDrop(packet.packetId())
        sendOnWire(packet)
        echoLocally(content, packet.timestampMs, isPrivate = true, isEncrypted = false, messageId = messageId)
    }

    private suspend fun sendPrivateEncrypted(
        to: PeerID,
        content: String,
        messageId: String,
        originalTimestampMs: Long? = null,
    ) {
        val session = noiseSessions.getOrCreate(to)
        val payload = noisePayloadBytesFor(messageId, content, originalTimestampMs)

        when {
            session.isEstablished -> sendEncryptedPayload(session, to, payload)
            session.isHandshaking -> { session.queuePending(payload) }
            session.isNone -> {
                val msg1 = session.initiate()
                session.queuePending(payload)
                sendHandshakeMessage(to, msg1)
            }
            session.hasFailed -> {
                Logger.warn(LOG_TAG, "Session with $to failed (${session.failureReason}); resetting")
                noiseSessions.remove(to)
                val fresh = noiseSessions.getOrCreate(to)
                val msg1 = fresh.initiate()
                fresh.queuePending(payload)
                sendHandshakeMessage(to, msg1)
            }
        }
        echoLocally(content, nowMs(), isPrivate = true, isEncrypted = true, messageId = messageId)
    }

    private fun noisePayloadBytesFor(
        messageId: String,
        content: String,
        originalTimestampMs: Long? = null,
    ): ByteArray {
        val pm = PrivateMessagePacket(messageId, content, originalTimestampMs).encode()
        return NoisePayload(NoisePayload.Type.PRIVATE_MESSAGE, pm).encode()
    }

    private suspend fun sendHandshakeMessage(to: PeerID, handshakeBytes: ByteArray) {
        val packet = BitchatPacket.directed(
            type = MessageType.NOISE_HANDSHAKE,
            senderID = myPeerId,
            recipientID = to,
            payload = handshakeBytes,
            ttl = ProtocolConstants.DEFAULT_TTL,
            timestampMs = nowMs(),
        )
        deduplicator.shouldDrop(packet.packetId())
        sendOnWire(packet)
    }

    private suspend fun sendEncryptedPayload(session: NoiseSession, to: PeerID, plaintext: ByteArray) {
        val ciphertext = session.encrypt(plaintext)
        val packet = BitchatPacket.directed(
            type = MessageType.NOISE_ENCRYPTED,
            senderID = myPeerId,
            recipientID = to,
            payload = ciphertext,
            ttl = ProtocolConstants.DEFAULT_TTL,
            timestampMs = nowMs(),
        )
        deduplicator.shouldDrop(packet.packetId())
        sendOnWire(packet)
    }

    // ---------- Ingestion ----------

    private suspend fun handleIncoming(frame: TransportFrame) {
        val packet = BinaryProtocol.decode(frame.bytes) ?: run {
            Logger.warn(LOG_TAG, "handleIncoming: BitchatPacket decode failed via ${frame.linkId} (${frame.bytes.size}B)")
            return
        }
        if (packet.senderID == myPeerId) return
        if (deduplicator.shouldDrop(packet.packetId())) {
            Logger.info(LOG_TAG, "handleIncoming dedup-drop pktId=${packet.packetId().toHexString().take(16)}… via ${frame.linkId}")
            return
        }
        if (!isTimestampAcceptable(packet)) {
            Logger.warn(LOG_TAG, "handleIncoming timestamp out of window from ${packet.senderID} via ${frame.linkId}")
            return
        }
        Logger.info(
            LOG_TAG,
            "handleIncoming type=${packet.type} from=${packet.senderID} via=${frame.linkId} " +
                "ttl=${packet.ttl.toInt() and 0xFF} size=${frame.bytes.size}",
        )

        // Stats: count EVERY received packet (after deduplication, so duplicates
        // arriving over several mesh paths are not counted).
        statsBumper.packetReceived(frame.bytes.size)

        val forMe = packet.hasRecipient && packet.recipientID == myPeerId
        val isBroadcast = !packet.hasRecipient

        // Like ANNOUNCE/LEAVE below: an impersonated plaintext message is dropped
        // here, without caching it for sync or relaying it.
        if (packet.type.isPlainContent && !isContentSenderAuthentic(packet)) {
            Logger.warn(LOG_TAG, "${packet.type} from ${packet.senderID} dropped: missing or invalid signature")
            return
        }

        when (packet.type) {
            // ANNOUNCE and LEAVE are the two packets that change the identity catalogue,
            // so they are validated cryptographically and, if they fail, dropped here —
            // before the relay block below. A forged control packet must not spread
            // through the mesh even though we discard it ourselves.
            MessageType.ANNOUNCE -> if (!handleAnnounce(packet, frame.linkId)) return
            MessageType.MESSAGE -> if (forMe || isBroadcast) handleMessage(packet)
            MessageType.LEAVE -> if (!handleLeave(packet)) return
            MessageType.NOISE_HANDSHAKE -> if (forMe) handleNoiseHandshake(packet)
            MessageType.NOISE_ENCRYPTED -> if (forMe) handleNoiseEncrypted(packet)
            MessageType.FRAGMENT -> if (forMe || isBroadcast) handleFragment(packet, frame.linkId)
            MessageType.REQUEST_SYNC -> handleRequestSync(packet, frame.linkId)
            MessageType.FILE_TRANSFER -> if (forMe || isBroadcast) handleFileTransfer(packet, isPrivate = forMe, isEncrypted = false)
            else -> { /* other types */ }
        }

        // Cache for gossip sync (REQUEST_SYNC). It happens AFTER the `when`, so only
        // what passed validation goes in: if we stored it earlier, we would refuse to
        // relay a forged ANNOUNCE or LEAVE but still serve it to neighbours asking for
        // sync — the same packet, spread through the back door.
        //
        // Control packets are excluded by design: resending old announces adds
        // nothing (every peer announces itself every ~10 s) and resending old LEAVEs
        // is actively harmful. Re-emitting REQUEST_SYNC makes no sense either.
        if (isBroadcast && packet.type.isGossipable) {
            recentPackets.add(packet.packetId(), frame.bytes)
        }

        if (relayPolicy.shouldRelay(packet, myPeerId)) {
            val relayed = relayPolicy.decrementTtl(packet)
            if ((relayed.ttl.toInt() and 0xFF) > 0) {
                val relayedWire = BinaryProtocol.encode(relayed)
                transport.broadcast(relayedWire, excludeLinkId = frame.linkId)
                statsBumper.packetRelayed(relayedWire.size)
            }
        }

        // Store-and-forward: if it is addressed to a peer we do not know, keep the
        // ORIGINAL bytes to forward when it shows up. The window is short (90 s) to
        // stay within the receiver's timestamp tolerance.
        if (packet.hasRecipient && !forMe) {
            val recipient = packet.recipientID
            if (recipient != null && recipient !in peers.value) {
                storeAndForward.store(recipient, frame.bytes)
            }
        }
    }

    private fun isTimestampAcceptable(packet: BitchatPacket): Boolean {
        val now = nowMs()
        val drift = packet.timestampMs - now
        return drift <= ProtocolConstants.TIMESTAMP_FUTURE_TOLERANCE_MS &&
            -drift <= ProtocolConstants.TIMESTAMP_PAST_TOLERANCE_MS
    }

    /**
     * Validates and applies an ANNOUNCE. Returns `false` if the packet fails
     * validation, in which case the caller must drop it without relaying it.
     *
     * Three checks, in increasing order of cost:
     *
     *  1. **PeerID binding.** `senderID` must be exactly
     *     `SHA-256(noisePublicKey)[0..7]`. Without this, anyone can announce
     *     someone else's PeerID and capture their traffic.
     *  2. **Signature.** The packet is signed with the Ed25519 key it declares
     *     itself (self-signed, TOFU). This does not prove *who* it is, but it does
     *     prove the (peerID, noiseKey, signingKey) trio was emitted by the holder of
     *     that signing key, which makes the pin in step 3 meaningful.
     *  3. **Key pinning.** [PeerManager] rejects the announce if it contradicts the
     *     keys already pinned for that PeerID.
     *
     * **Known TOFU boundary.** Public keys are, by definition, public: an attacker
     * can copy the victim's `noisePublicKey`, derive the correct PeerID and
     * self-sign the announce with *their own* Ed25519 key. If it arrives before
     * the victim's, it wins the pin. What the attacker cannot do is complete the
     * Noise handshake for that PeerID, because they do not hold the private key —
     * which is why real authentication is set by [PeerManager.markAuthenticated]
     * from [handleNoiseHandshake] and not by this path. A contact verified by QR
     * is outside that window: its pin arrives through `trusted` seeding and no
     * announce can displace it.
     */
    private fun handleAnnounce(packet: BitchatPacket, linkId: String): Boolean {
        val announcement = runCatching { AnnouncementPacket.decode(packet.payload) }.getOrNull()
            ?: return false

        val derived = runCatching { PeerID.fromNoisePublicKey(announcement.noisePublicKey) }
            .getOrNull()
        if (derived != packet.senderID) {
            Logger.warn(
                LOG_TAG,
                "ANNOUNCE dropped: senderID=${packet.senderID.toHex()} does not derive from the " +
                    "announced Noise key (derived=${derived?.toHex() ?: "unreadable"})",
            )
            return false
        }

        if (!PacketSigning.verify(packet, announcement.signingPublicKey)) {
            Logger.warn(
                LOG_TAG,
                "ANNOUNCE from ${packet.senderID.toHex()} dropped: missing or invalid signature",
            )
            return false
        }

        val isFirstSeen = packet.senderID !in peers.value
        val result = peerManager.observeAnnounce(
            peerId = packet.senderID,
            nickname = announcement.nickname,
            noisePublicKey = announcement.noisePublicKey,
            signingPublicKey = announcement.signingPublicKey,
            linkId = linkId.takeIf { (packet.ttl.toInt() and 0xFF) == ProtocolConstants.DEFAULT_TTL.toInt() },
            capabilities = announcement.capabilities,
        )
        if (!result.accepted) return false
        if (isFirstSeen) statsBumper.peerSeen()

        // If it is a new peer, drain the store-and-forward cache: any packet
        // addressed to it that we received while it was away is re-injected into the
        // mesh.
        if (isFirstSeen) {
            scope.launch {
                val pending = storeAndForward.drainFor(packet.senderID)
                for (wire in pending) {
                    transport.broadcast(wire)
                }
            }
        }
        return true
    }

    /**
     * Validates and applies a LEAVE. Returns `false` if it fails validation.
     *
     * The signature must verify against the key **pinned** for that PeerID, not
     * against a key carried in the packet: LEAVE carries no keys, and accepting
     * any key would mean verifying nothing. As a consequence, a LEAVE from a peer
     * we do not have in the catalogue is dropped — there is nothing to evict and
     * no key to check against.
     *
     * Before this, LEAVE was an unauthenticated packet with a 0-byte payload: any
     * device in range could evict anyone from everybody else's catalogue.
     *
     * A replay inside the timestamp window is stopped by the deduplicator (the
     * `packetId` covers type, sender, timestamp and payload, so a literal replay
     * has the same id), and in the worst case the peer reappears with its next
     * periodic announce (~10 s).
     */
    private fun handleLeave(packet: BitchatPacket): Boolean {
        val pinnedSigningKey = peerManager.pinnedSigningKey(packet.senderID)
        if (pinnedSigningKey == null) {
            Logger.warn(
                LOG_TAG,
                "LEAVE from ${packet.senderID.toHex()} dropped: unknown peer, no pinned key",
            )
            return false
        }
        if (!PacketSigning.verify(packet, pinnedSigningKey)) {
            Logger.warn(
                LOG_TAG,
                "LEAVE from ${packet.senderID.toHex()} dropped: missing or invalid signature",
            )
            return false
        }
        // Only remove it from the catalogue of visible peers. Its Noise session is
        // NOT touched: LEAVE means "I am leaving the mesh", not "delete the keys we
        // share". Since mesh.stop() no longer wipes them either, both sessions stay
        // consistent to decrypt packets cached on a node.
        peerManager.observeLeave(packet.senderID)
        return true
    }

    private suspend fun handleMessage(packet: BitchatPacket) {
        val content = packet.payload.decodeToString()
        val isPrivate = packet.hasRecipient && packet.recipientID == myPeerId
        _incomingChat.emit(
            IncomingChatMessage(
                sender = packet.senderID,
                nickname = peers.value[packet.senderID]?.nickname,
                content = content,
                isPrivate = isPrivate,
                isEncrypted = false,
                timestampMs = packet.timestampMs,
                isOwnEcho = false,
                messageId = null,
            )
        )
    }

    private suspend fun handleNoiseHandshake(packet: BitchatPacket) {
        val sender = packet.senderID
        Logger.info(
            LOG_TAG,
            "handleNoiseHandshake from $sender bytes=${packet.payload.size} " +
                "(msg${if (packet.payload.size < NOISE_MSG2_MIN_SIZE) "1" else "2/3"})",
        )
        if (myNoiseStaticKeyPair() == null) {
            Logger.warn(LOG_TAG, "Cannot process NOISE_HANDSHAKE from $sender: no local KeyPair")
            return
        }
        val existing = noiseSessions.get(sender)
        // Case A: the peer restarted its session (we had Established). Its new msg1
        // is useless against our stale AEAD keys — reset.
        if (existing != null && existing.isEstablished) {
            Logger.info(LOG_TAG, "peer $sender restarted handshake; resetting local session")
            noiseSessions.remove(sender)
            pendingEncrypted.remove(sender)
        }
        // Case B: XX collision — both sides called `initiate()` almost at the same
        // time (typically when both outbox flushers fire after a simultaneous mesh
        // toggle). Our local state is `Initiating`, waiting for a msg2 (≥ 80 B with
        // E+S), but we received a msg1 (32 B with only E). Deterministic tie-breaker:
        // the lexicographically smaller peerID keeps the initiator role; the larger
        // one yields and becomes the responder.
        else if (existing != null && existing.isInitiating &&
                 packet.payload.size < NOISE_MSG2_MIN_SIZE) {
            val weAreLower = lexCompare(myPeerId.bytes, sender.bytes) < 0
            if (weAreLower) {
                Logger.info(LOG_TAG, "handshake collision with $sender; we keep initiator role")
                return
            }
            Logger.info(LOG_TAG, "handshake collision with $sender; yielding to responder role")
            noiseSessions.remove(sender)
            pendingEncrypted.remove(sender)
        }
        val session = noiseSessions.getOrCreate(sender)
        when (val step = session.processHandshakeMessage(packet.payload)) {
            is NoiseSession.StepResult.Continue -> {
                sendHandshakeMessage(sender, step.outgoing)
            }
            is NoiseSession.StepResult.Established -> {
                // Identity binding BEFORE emitting msg3 or flushing the queue of pending
                // plaintext. The XX handshake proves the other end holds the private key for
                // `remoteStaticPublicKey`, but on its own it says nothing about the PeerID it
                // claims: without this check, whoever claims the victim's PeerID completes
                // the handshake with their own key and receives the messages meant for the
                // victim.
                if (!bindSessionToIdentity(sender, session)) {
                    noiseSessions.remove(sender)
                    pendingEncrypted.remove(sender)
                    return
                }
                step.outgoingHandshakeMessage?.let { sendHandshakeMessage(sender, it) }
                for (pending in step.pendingToFlush) {
                    sendEncryptedPayload(session, sender, pending)
                }
                // The peer may have sent one or more NOISE_ENCRYPTED packets before we
                // finished the handshake (msg3 + ciphertext racing cross-platform). Process
                // them now that the session is live.
                drainPendingEncrypted(sender)
            }
            is NoiseSession.StepResult.Failed -> {
                Logger.warn(LOG_TAG, "Noise handshake with $sender failed: ${step.reason}")
                noiseSessions.remove(sender)
            }
        }
    }

    /**
     * Checks that the freshly established Noise session with [sender] really
     * belongs to that PeerID, and marks it authenticated if so.
     *
     * The proof is the canonical derivation: the static key the peer proved it
     * holds during the handshake must yield exactly its PeerID
     * (`SHA-256(remoteStatic)[0..7]`). Since this is the same criterion used to
     * validate its ANNOUNCE, both paths converge on the same identity and neither
     * has to be trusted on its own.
     *
     * It is also checked against the key pinned in [PeerManager] when we know it.
     * That is redundant with the derivation — two keys that derive to the same
     * PeerID are the same key barring a SHA-256 collision — but it gives a clear
     * diagnostic and protects the QR-verified contact case, whose pin is stronger
     * than any announce.
     *
     * @return `false` if the session must be destroyed.
     */
    private fun bindSessionToIdentity(sender: PeerID, session: NoiseSession): Boolean {
        val remoteStatic = session.remoteStaticPublicKey
        if (remoteStatic == null) {
            Logger.warn(LOG_TAG, "session with $sender established without a remote static key; dropped")
            return false
        }
        val derived = runCatching { PeerID.fromNoisePublicKey(remoteStatic) }.getOrNull()
        if (derived != sender) {
            Logger.warn(
                LOG_TAG,
                "binding failed: the static key of $sender derives to " +
                    "${derived?.toHex() ?: "unreadable"}; session dropped",
            )
            return false
        }
        val pinned = peerManager.pinnedNoiseKey(sender)
        if (pinned != null && !pinned.contentEquals(remoteStatic)) {
            Logger.warn(
                LOG_TAG,
                "binding failed: the static key of $sender contradicts the pinned one; session dropped",
            )
            return false
        }
        peerManager.markAuthenticated(sender)
        return true
    }

    private suspend fun handleNoiseEncrypted(packet: BitchatPacket) {
        val sender = packet.senderID
        val session = noiseSessions.get(sender)
        if (session == null || !session.isEstablished) {
            // Cross-platform it is common to receive the first NOISE_ENCRYPTED before the
            // handshake has completed locally (the initiator sends msg3 + ciphertext
            // together). Instead of dropping it, keep it until the handshake establishes
            // the session and then process it in `drainPendingEncrypted`.
            bufferEncrypted(sender, packet)
            // 🔧 Desynchronisation: if there is NO session (not even handshaking) but we
            // receive NOISE_ENCRYPTED from the peer, it believes the session is alive but
            // we lost it (process restart, identity change, etc.). Waiting passively
            // would buffer its packets forever, because the peer will not send a new
            // handshake without a reason. WE initiate a msg1 — the peer receives it and
            // resets its session (case A in handleNoiseHandshake), and the handshake
            // completes.
            val current = noiseSessions.get(sender)
            if (current == null || current.isNone || current.hasFailed) {
                if (myNoiseStaticKeyPair() != null) {
                    Logger.info(LOG_TAG, "received NOISE_ENCRYPTED without session — kicking handshake to $sender")
                    val fresh = noiseSessions.getOrCreate(sender)
                    runCatching {
                        val msg1 = fresh.initiate()
                        sendHandshakeMessage(sender, msg1)
                    }.onFailure { Logger.warn(LOG_TAG, "kick handshake to $sender failed: ${it.message}") }
                }
            }
            return
        }
        decryptAndDispatch(sender, packet, session)
    }

    private fun bufferEncrypted(sender: PeerID, packet: BitchatPacket) {
        if (sender !in pendingEncrypted && pendingEncrypted.size >= MAX_PENDING_ENCRYPTED_PEERS) {
            // Evict the peer whose oldest packet has been waiting longest: it is the least
            // likely to complete a handshake and the natural candidate if someone is
            // inflating the map.
            val victim = pendingEncrypted.entries
                .minByOrNull { (_, list) -> list.firstOrNull()?.arrivedAtMs ?: Long.MAX_VALUE }
                ?.key
            if (victim == null) return
            pendingEncrypted.remove(victim)
            Logger.warn(
                LOG_TAG,
                "pre-handshake buffer full ($MAX_PENDING_ENCRYPTED_PEERS peers); " +
                    "evicted ${victim.toHex()}",
            )
        }
        val list = pendingEncrypted.getOrPut(sender) { mutableListOf() }
        if (list.size >= MAX_BUFFERED_ENCRYPTED) {
            list.removeAt(0) // FIFO eviction when the cap is exceeded.
        }
        list.add(BufferedEncrypted(packet, nowMs()))
        Logger.info(LOG_TAG, "buffered NOISE_ENCRYPTED from $sender (queue=${list.size})")
    }

    private suspend fun drainPendingEncrypted(sender: PeerID) {
        val list = pendingEncrypted.remove(sender) ?: return
        val session = noiseSessions.get(sender) ?: return
        if (!session.isEstablished) {
            pendingEncrypted[sender] = list
            return
        }
        Logger.info(LOG_TAG, "draining ${list.size} buffered NOISE_ENCRYPTED for $sender")
        for (entry in list) {
            // What was buffered arrived before this session existed: it may be encrypted
            // with the previous one (the peer kept using it while we had lost it). Failing
            // to decrypt it says nothing about the new session, so we do not drop it:
            // previously every stale packet in the buffer forced another full handshake,
            // which in turn reset the peer's session.
            decryptAndDispatch(sender, entry.packet, session, resetOnFailure = false)
        }
    }

    private suspend fun decryptAndDispatch(
        sender: PeerID,
        packet: BitchatPacket,
        session: NoiseSession,
        resetOnFailure: Boolean = true,
    ) {
        val plaintext = runCatching { session.decrypt(packet.payload) }.getOrElse {
            Logger.warn(LOG_TAG, "Failed to decrypt NOISE_ENCRYPTED from $sender: ${it.message}")
            if (!resetOnFailure) return
            // A Poly1305 tag mismatch usually means the Noise counter/nonce drifted
            // (typically because an intermediate BLE frame was lost, or Bluetooth was
            // toggled on only one side). Once out of sync, EVERY following decryption
            // fails. We reset the local session AND proactively trigger a new handshake:
            // the sender STILL thinks its session is fine, so without this it would keep
            // sending packets we cannot decrypt. When it receives our msg1 against its
            // Established session, its `handleNoiseHandshake` takes case A → resets its
            // session and the handshake completes with fresh keys on both sides.
            noiseSessions.remove(sender)
            pendingEncrypted.remove(sender)
            if (myNoiseStaticKeyPair() != null) {
                runCatching {
                    val fresh = noiseSessions.getOrCreate(sender)
                    val msg1 = fresh.initiate()
                    Logger.info(LOG_TAG, "kicking re-handshake to $sender after decrypt failure")
                    sendHandshakeMessage(sender, msg1)
                }.onFailure {
                    Logger.warn(LOG_TAG, "post-decrypt-fail rehandshake to $sender failed: ${it.message}")
                }
            }
            return
        }
        val noisePayload = runCatching { NoisePayload.decode(plaintext) }.getOrNull() ?: return
        statsBumper.messageDecrypted()
        when (noisePayload.type) {
            NoisePayload.Type.PRIVATE_MESSAGE -> {
                val pm = runCatching { PrivateMessagePacket.decode(noisePayload.body) }.getOrNull()
                    ?: return
                // If the sender included `originalTimestampMs` (manual resend), use it to
                // place the message in its original chronological position. Older peers do
                // not send that field → fall back to the outer packet's timestamp.
                _incomingChat.emit(
                    IncomingChatMessage(
                        sender = sender,
                        nickname = peers.value[sender]?.nickname,
                        content = pm.content,
                        isPrivate = true,
                        isEncrypted = true,
                        timestampMs = pm.originalTimestampMs ?: packet.timestampMs,
                        isOwnEcho = false,
                        messageId = pm.messageID,
                    )
                )
                // Automatic delivery ACK: the sender shows ✓✓ when it sees it.
                runCatching { sendDeliveryAck(sender, pm.messageID, NoisePayload.Type.DELIVERED) }
                    .onFailure { Logger.warn(LOG_TAG, "DELIVERED ack send failed: ${it.message}") }
            }
            NoisePayload.Type.FILE_TRANSFER -> {
                handleFileTransferInner(
                    senderID = sender,
                    filePacketBytes = noisePayload.body,
                    timestampMs = packet.timestampMs,
                    isPrivate = true,
                    isEncrypted = true,
                )
            }
            NoisePayload.Type.DELIVERED -> {
                val messageId = noisePayload.body.decodeToString()
                if (messageId.isNotBlank()) {
                    _deliveryAcks.emit(DeliveryAck(sender, messageId, DeliveryAck.Kind.DELIVERED))
                }
            }
            NoisePayload.Type.READ_RECEIPT -> {
                val messageId = noisePayload.body.decodeToString()
                if (messageId.isNotBlank()) {
                    _deliveryAcks.emit(DeliveryAck(sender, messageId, DeliveryAck.Kind.READ))
                }
            }
            else -> {
                // VERIFY_*, FAVORITE_NOTIFY, GROUP_* (legacy): future or dropped. Groups were
                // removed in favour of 1:1 chat.
            }
        }
    }

    /**
     * Sends a delivery or read ack (NoisePayload.Type.DELIVERED / READ_RECEIPT)
     * over the Noise session established with [to]. No-op if the session is not
     * alive (the peer asked for an ack but we can no longer encrypt; acceptable
     * because the peer will detect the loss through its own timeout).
     */
    suspend fun sendAck(to: PeerID, messageId: String, kind: DeliveryAck.Kind) {
        val payloadType = when (kind) {
            DeliveryAck.Kind.DELIVERED -> NoisePayload.Type.DELIVERED
            DeliveryAck.Kind.READ -> NoisePayload.Type.READ_RECEIPT
        }
        sendDeliveryAck(to, messageId, payloadType)
    }

    private suspend fun sendDeliveryAck(
        to: PeerID,
        messageId: String,
        type: NoisePayload.Type,
    ) {
        val session = noiseSessions.get(to) ?: return
        if (!session.isEstablished) return
        val noisePayload = NoisePayload(type, messageId.encodeToByteArray()).encode()
        sendEncryptedPayload(session, to, noisePayload)
    }

    /**
     * Handler for a direct FILE_TRANSFER (plaintext, broadcast or private without
     * Noise). Decodes the BitchatFilePacket, stores it on disk and emits an
     * IncomingChatMessage.
     */
    private suspend fun handleFileTransfer(packet: BitchatPacket, isPrivate: Boolean, isEncrypted: Boolean) {
        handleFileTransferInner(
            senderID = packet.senderID,
            filePacketBytes = packet.payload,
            timestampMs = packet.timestampMs,
            isPrivate = isPrivate,
            isEncrypted = isEncrypted,
        )
    }

    private suspend fun handleFileTransferInner(
        senderID: PeerID,
        filePacketBytes: ByteArray,
        timestampMs: Long,
        isPrivate: Boolean,
        isEncrypted: Boolean,
    ) {
        val file = runCatching { BitchatFilePacket.decode(filePacketBytes) }.getOrNull() ?: return
        if (file.content.size > ProtocolConstants.MAX_FILE_TRANSFER_BYTES) {
            Logger.warn(LOG_TAG, "FILE_TRANSFER from $senderID dropped: ${file.content.size} B exceeds the maximum")
            return
        }
        val localPath = "${fileSystem.cacheDir()}/incoming/${senderID.toHex()}/" +
            incomingFileName(file.fileName, file.messageId ?: "$timestampMs")
        runCatching { fileSystem.write(localPath, file.content) }.onFailure {
            Logger.warn(LOG_TAG, "FILE_TRANSFER: error writing to $localPath: ${it.message}")
            return
        }
        _incomingChat.emit(
            IncomingChatMessage(
                sender = senderID,
                nickname = peers.value[senderID]?.nickname,
                content = file.fileName,
                isPrivate = isPrivate,
                isEncrypted = isEncrypted,
                timestampMs = timestampMs,
                isOwnEcho = false,
                // Propagate the messageId from the wire format (TLV 0x05). If the remote peer
                // sent one, use it as the stable id; otherwise (older peer or broadcast
                // transfer) the ingestor falls back to `${timestamp}-${peerHex}`.
                messageId = file.messageId,
                attachment = ReceivedAttachment(
                    fileName = file.fileName,
                    mimeType = file.mimeType,
                    // The real size is that of the received content; the FILE_SIZE TLV is
                    // declared by the sender and need not match.
                    sizeBytes = file.content.size.toLong(),
                    localPath = localPath,
                ),
            )
        )
        // Delivery ACK for encrypted private files — mirrors the one already sent for
        // PRIVATE_MESSAGE. It only makes sense with a messageId and a live Noise
        // session (plaintext broadcasts are not acknowledged).
        if (isPrivate && isEncrypted && file.messageId != null) {
            runCatching {
                sendDeliveryAck(senderID, file.messageId, NoisePayload.Type.DELIVERED)
            }.onFailure { Logger.warn(LOG_TAG, "DELIVERED ack (file) failed: ${it.message}") }
        }
    }

    /**
     * On-disk name of a received attachment: `<id>-<sanitised name>`.
     *
     * The message id prefix is what makes it unique. Names are chosen by the
     * sender and repeat (`voice-5s.m4a`, `image.jpg`); with the name alone, a
     * second voice note of the same length overwrote the first one's file and the
     * old message started playing the new audio.
     */
    private fun incomingFileName(fileName: String, uniqueId: String): String {
        val unsafe = Regex("[^A-Za-z0-9._-]")
        val name = fileName.replace(unsafe, "_").take(120)
            .takeUnless { it.isBlank() || it.all { c -> c == '.' } } ?: "file"
        val id = uniqueId.replace(unsafe, "_").take(64)
        return "$id-$name"
    }

    /**
     * Emits a `REQUEST_SYNC` with a GCS filter of our recent packetIds to direct
     * neighbours (TTL=0, never relayed). Each neighbour compares the filter with
     * its own recent packets and sends us what we are missing.
     *
     * Should be called periodically (every ~30 s) or when a peer reappears after a
     * connection blip.
     */
    suspend fun broadcastSyncRequest() {
        val ids = recentPackets.snapshotIds()
        val filter = GcsFilter.build(ids)
        val payload = RequestSyncPayload.encode(filter)
        val packet = BitchatPacket.broadcast(
            type = MessageType.REQUEST_SYNC,
            senderID = myPeerId,
            payload = payload,
            ttl = 0, // direct neighbours only
            timestampMs = nowMs(),
        )
        deduplicator.shouldDrop(packet.packetId())
        transport.broadcast(BinaryProtocol.encode(packet))
    }

    /**
     * Answers an incoming `REQUEST_SYNC`: for every packet in our recent packets
     * that is NOT in the peer's filter, we resend the original wire bytes straight
     * to the link it came from.
     *
     * Designed for direct neighbours (TTL=0 on the request). If the receiver had
     * not seen the packet (it was not in its filter), it processes it normally;
     * if it had, its deduplicator discards the copy.
     */
    private suspend fun handleRequestSync(packet: BitchatPacket, linkId: String) {
        if (packet.senderID == myPeerId) return
        val filter = RequestSyncPayload.decode(packet.payload) ?: return
        // One batch at a time per link and only a few in total: REQUEST_SYNC is not
        // signed and each one can ask for the whole cache. A request that arrives
        // while a batch is in progress is ignored; the peer repeats it in the next
        // gossip cycle (bitchat-android 17c1d102).
        val job = syncResponsesMutex.withLock {
            syncResponses.entries.removeAll { !it.value.isActive }
            if (syncResponses[linkId] != null || syncResponses.size >= MAX_CONCURRENT_SYNC_RESPONSES) {
                Logger.info(LOG_TAG, "REQUEST_SYNC via $linkId ignored: sync response in progress")
                return
            }
            // Decide what is missing now, with the cache as it was at request time.
            val missing = recentPackets.snapshotEntries()
                .filter { it.wireBytes.isNotEmpty() && !filter.contains(it.packetId) }
            if (missing.isEmpty()) return
            // Outside the ingestion coroutine so the rest of the traffic is not held up
            // while the batch is paced. The order is the cache's: oldest to newest. LAZY
            // so it is registered before it starts running, and started outside the lock.
            scope.launch(start = CoroutineStart.LAZY) {
                missing.forEachIndexed { index, entry ->
                    if (index > 0) delay(SYNC_RESPONSE_PACING_MS)
                    ensureActive()
                    // Resend only to the link that asked for the sync (direct peer).
                    transport.sendTo(linkId, entry.wireBytes)
                }
            }.also { syncResponses[linkId] = it }
        }
        job.start()
    }

    /**
     * Accepts a FRAGMENT and, if it completes the reassembly, rebuilds the
     * original packet (carried inside the fragments' payload as encoded bytes) and
     * processes it as if it had arrived directly.
     *
     * Periodic cleanup of orphaned fragments lives in the maintenance loop.
     */
    private suspend fun handleFragment(packet: BitchatPacket, linkId: String) {
        val fragment = runCatching { FragmentPayload.decode(packet.payload) }.getOrNull() ?: return
        val reassembled = fragmentManager.accept(packet.senderID, fragment) ?: return
        // The reassembled payload is the encoded bytes of the ORIGINAL packet.
        val originalPacket = BinaryProtocol.decode(reassembled.payload) ?: return
        // The original must be what the fragments claimed to carry: the declared type
        // is what set the size limits of the reassembly, and the sender is the key it
        // was reassembled under. If either does not match, someone smuggled a foreign
        // packet inside their fragments.
        if (originalPacket.type != reassembled.originalType) {
            Logger.warn(LOG_TAG, "FRAGMENT from ${packet.senderID}: original is ${originalPacket.type}, declared ${reassembled.originalType}; dropped")
            return
        }
        if (originalPacket.senderID != packet.senderID) {
            Logger.warn(LOG_TAG, "FRAGMENT from ${packet.senderID} reassembles a packet from ${originalPacket.senderID}; dropped")
            return
        }
        // The fragments passed the timestamp window on their own, but the original
        // carries its own timestamp: without this check, fragmenting an old packet was
        // enough to re-inject it outside the window.
        if (!isTimestampAcceptable(originalPacket)) {
            Logger.warn(LOG_TAG, "FRAGMENT from ${packet.senderID}: original outside the timestamp window")
            return
        }
        if (originalPacket.type.isPlainContent && !isContentSenderAuthentic(originalPacket)) {
            Logger.warn(LOG_TAG, "fragmented ${originalPacket.type} from ${packet.senderID} dropped: missing or invalid signature")
            return
        }
        // Re-process it as if it had arrived intact. Important: do NOT deduplicate
        // again, because the original's packetId differs from the fragments'
        // packetIds. Do mark it as seen so a duplicate is not reassembled again.
        if (deduplicator.shouldDrop(originalPacket.packetId())) return

        val forMe = originalPacket.hasRecipient && originalPacket.recipientID == myPeerId
        val isBroadcast = !originalPacket.hasRecipient

        when (originalPacket.type) {
            // Same validation as the non-fragmented path: the signature travels inside
            // the reassembled bytes, so a fragmented ANNOUNCE/LEAVE is verified the same
            // way. There is no relay of the original to cut here (fragments are relayed on
            // their own as independent packets), so the boolean is ignored.
            MessageType.ANNOUNCE -> handleAnnounce(originalPacket, linkId)
            MessageType.MESSAGE -> if (forMe || isBroadcast) handleMessage(originalPacket)
            MessageType.LEAVE -> handleLeave(originalPacket)
            MessageType.NOISE_HANDSHAKE -> if (forMe) handleNoiseHandshake(originalPacket)
            MessageType.NOISE_ENCRYPTED -> if (forMe) handleNoiseEncrypted(originalPacket)
            MessageType.FILE_TRANSFER ->
                if (forMe || isBroadcast)
                    handleFileTransfer(originalPacket, isPrivate = forMe, isEncrypted = false)
            else -> { /* FRAGMENT-inside-FRAGMENT nesting is not supported (should not happen) */ }
        }
    }

    private suspend fun echoFileLocally(
        fileName: String,
        mimeType: String,
        sizeBytes: Long,
        timestampMs: Long,
        isPrivate: Boolean,
        isEncrypted: Boolean,
        messageId: String?,
        localPath: String?,
    ) {
        _incomingChat.emit(
            IncomingChatMessage(
                sender = myPeerId,
                nickname = myNickname(),
                content = fileName,
                isPrivate = isPrivate,
                isEncrypted = isEncrypted,
                timestampMs = timestampMs,
                isOwnEcho = true,
                messageId = messageId,
                attachment = if (localPath != null) ReceivedAttachment(fileName, mimeType, sizeBytes, localPath) else null,
            )
        )
    }

    private suspend fun echoLocally(
        content: String,
        timestampMs: Long,
        isPrivate: Boolean,
        isEncrypted: Boolean,
        messageId: String?,
    ) {
        _incomingChat.emit(
            IncomingChatMessage(
                sender = myPeerId,
                nickname = myNickname(),
                content = content,
                isPrivate = isPrivate,
                isEncrypted = isEncrypted,
                timestampMs = timestampMs,
                isOwnEcho = true,
                messageId = messageId,
            )
        )
    }
}
