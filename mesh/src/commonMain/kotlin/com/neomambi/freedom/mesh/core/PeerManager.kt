// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.core

import com.neomambi.freedom.mesh.domain.PeerID
import com.neomambi.freedom.mesh.platform.Logger
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

private const val LOG_TAG = "PeerManager"

private fun ByteArray?.contentEqualsNullable(other: ByteArray?): Boolean = when {
    this == null -> other == null
    other == null -> false
    else -> contentEquals(other)
}

/**
 * Catalogue of peers observed on the mesh. `MeshService` updates it when it
 * processes verified `ANNOUNCE`s, and it is published as a `StateFlow` for the
 * UI to collect.
 *
 * ## Key pinning
 *
 * A peer's keys are pinned the first time they are seen and **do not change**
 * with later announces. Without this rule, anyone able to emit an ANNOUNCE
 * with someone else's PeerID would overwrite their keys and divert the Noise
 * handshake to themselves. A legitimate key change (reinstall, identity reset)
 * produces a different PeerID — because it is derived from the Noise public
 * key — and therefore arrives as a new peer, not as an overwrite.
 *
 * The exception is `trusted` seeding: scanning a contact's QR code in person
 * is a deliberate user action and does replace the pin.
 *
 * ## Capacity
 *
 * The map is bounded ([maxPeers]): the keys are chosen by whoever emits the
 * announce, so without a bound it is a memory-exhaustion vector. When full,
 * the least recently seen unauthenticated peer is evicted; if every peer is
 * Noise-authenticated, the newcomer is rejected.
 */
class PeerManager(
    private val nowMs: () -> Long,
    private val maxPeers: Int = DEFAULT_MAX_PEERS,
) {

    private val _peers = MutableStateFlow<Map<PeerID, KnownPeer>>(emptyMap())
    val peers: StateFlow<Map<PeerID, KnownPeer>> = _peers.asStateFlow()

    private var frozen = false
    fun debugSeed(list: List<KnownPeer>) { frozen = true; _peers.value = list.associateBy { it.peerId } }

    /**
     * Immutable snapshot of a visible peer.
     *
     * @param directLinkId      link the last ANNOUNCE arrived on — `null` if the
     *                          peer is only known through a relay (not direct).
     * @param authenticatedAtMs when a Noise session proved that the peer holds the
     *                          private key matching [noisePublicKey]. `null` while
     *                          its identity is only a claim from its ANNOUNCE.
     * @param capabilities      `AnnouncementPacket.CAP_*` bitfield from its last
     *                          ANNOUNCE (signed with the pinned key).
     */
    data class KnownPeer(
        val peerId: PeerID,
        val nickname: String?,
        val noisePublicKey: ByteArray?,
        val signingPublicKey: ByteArray?,
        val firstSeenMs: Long,
        val lastSeenMs: Long,
        val directLinkId: String?,
        val authenticatedAtMs: Long? = null,
        val capabilities: Int = 0,
    ) {
        val isDirectlyConnected: Boolean get() = directLinkId != null

        /**
         * `true` once the identity was proven by a completed Noise handshake. An
         * unauthenticated peer only *claims* to be who it says.
         */
        val isAuthenticated: Boolean get() = authenticatedAtMs != null

        /**
         * **Structural** equality over every field.
         *
         * It used to compare only `peerId`, which silently broke every state update:
         * `MutableStateFlow` drops writes whose new value `equals` the current one, so
         * a map with the same PeerIDs was considered identical and neither
         * `lastSeenMs`, nor `directLinkId`, nor authentication were ever applied. The
         * visible symptom was that a peer that was present and announcing every 10 s
         * vanished from the list when `INACTIVITY_TIMEOUT_MS` elapsed, because its
         * `lastSeenMs` was still that of the first announce.
         *
         * Keys are compared by content: they are `ByteArray`s and reference equality
         * would always be `false`, causing continuous emissions.
         */
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is KnownPeer) return false
            return peerId == other.peerId &&
                nickname == other.nickname &&
                firstSeenMs == other.firstSeenMs &&
                lastSeenMs == other.lastSeenMs &&
                directLinkId == other.directLinkId &&
                authenticatedAtMs == other.authenticatedAtMs &&
                capabilities == other.capabilities &&
                noisePublicKey.contentEqualsNullable(other.noisePublicKey) &&
                signingPublicKey.contentEqualsNullable(other.signingPublicKey)
        }

        override fun hashCode(): Int {
            var result = peerId.hashCode()
            result = 31 * result + (nickname?.hashCode() ?: 0)
            result = 31 * result + firstSeenMs.hashCode()
            result = 31 * result + lastSeenMs.hashCode()
            result = 31 * result + (directLinkId?.hashCode() ?: 0)
            result = 31 * result + (authenticatedAtMs?.hashCode() ?: 0)
            result = 31 * result + capabilities
            result = 31 * result + (noisePublicKey?.contentHashCode() ?: 0)
            result = 31 * result + (signingPublicKey?.contentHashCode() ?: 0)
            return result
        }
    }

    /** Result of observing an ANNOUNCE. */
    enum class AnnounceResult {
        /** New peer, accepted and added to the catalogue. */
        ACCEPTED_NEW,

        /** Known peer, refreshed (lastSeen, link, nickname). */
        ACCEPTED_REFRESH,

        /** Contradicts the keys pinned for that PeerID — discarded. */
        REJECTED_KEY_MISMATCH,

        /** Catalogue full of authenticated peers — discarded. */
        REJECTED_CAPACITY,
        ;

        val accepted: Boolean get() = this == ACCEPTED_NEW || this == ACCEPTED_REFRESH
    }

    /**
     * Observes an ANNOUNCE already verified by [MeshService].
     *
     * If [linkId] is not null, the announce is considered received directly over
     * that link (peer in BLE range). If it is null (relay), the previous
     * `directLinkId` is kept or left empty.
     *
     * @param trusted `true` only when the keys come from a QR code scanned in
     *                person; in that case they replace the existing pin.
     * @param capabilities bitfield from the ANNOUNCE; `null` keeps the known ones
     *                (QR seeding carries no capabilities).
     */
    fun observeAnnounce(
        peerId: PeerID,
        nickname: String,
        noisePublicKey: ByteArray,
        signingPublicKey: ByteArray,
        linkId: String?,
        trusted: Boolean = false,
        capabilities: Int? = null,
    ): AnnounceResult {
        // Screenshot mode: the seeded catalogue does not change with real nearby peers.
        if (frozen) return AnnounceResult.REJECTED_KEY_MISMATCH
        val now = nowMs()
        var result = AnnounceResult.ACCEPTED_REFRESH

        _peers.update { current ->
            val existing = current[peerId]

            if (existing != null && !trusted &&
                !keysMatchPin(existing, noisePublicKey, signingPublicKey)
            ) {
                Logger.warn(
                    LOG_TAG,
                    "ANNOUNCE from ${peerId.toHex()} contradicts the pinned keys; dropped",
                )
                result = AnnounceResult.REJECTED_KEY_MISMATCH
                return@update current
            }

            var working = current
            if (existing == null) {
                if (working.size >= maxPeers) {
                    val victim = evictionCandidate(working)
                    if (victim == null) {
                        Logger.warn(
                            LOG_TAG,
                            "peer catalogue full ($maxPeers authenticated); " +
                                "ANNOUNCE from ${peerId.toHex()} dropped",
                        )
                        result = AnnounceResult.REJECTED_CAPACITY
                        return@update current
                    }
                    working = working - victim
                }
                result = AnnounceResult.ACCEPTED_NEW
            }

            val updated = KnownPeer(
                peerId = peerId,
                nickname = nickname,
                noisePublicKey = noisePublicKey,
                signingPublicKey = signingPublicKey,
                firstSeenMs = existing?.firstSeenMs ?: now,
                lastSeenMs = now,
                directLinkId = linkId ?: existing?.directLinkId,
                // An ANNOUNCE never authenticates: only the Noise handshake proves possession
                // of the private key. Keep what was already proven.
                authenticatedAtMs = existing?.authenticatedAtMs,
                capabilities = capabilities ?: existing?.capabilities ?: 0,
            )
            working + (peerId to updated)
        }
        return result
    }

    /**
     * Marks [peerId] as authenticated: a Noise session completed and the remote
     * static key derived to exactly this PeerID.
     *
     * It does not create the entry if the peer is not in the catalogue — getting
     * here without a previously verified ANNOUNCE would mean accepting a handshake
     * from someone whose identity was never validated, and that entry must be
     * created by the ANNOUNCE path.
     */
    fun markAuthenticated(peerId: PeerID) {
        _peers.update { current ->
            val existing = current[peerId] ?: return@update current
            if (existing.isAuthenticated) return@update current
            current + (peerId to existing.copy(authenticatedAtMs = nowMs()))
        }
    }

    /** Returns the signing key pinned for [peerId], if known. */
    fun pinnedSigningKey(peerId: PeerID): ByteArray? = _peers.value[peerId]?.signingPublicKey

    /** Returns the Noise key pinned for [peerId], if known. */
    fun pinnedNoiseKey(peerId: PeerID): ByteArray? = _peers.value[peerId]?.noisePublicKey

    /** Marks the peer as having left the mesh (we received a verified `LEAVE`). */
    fun observeLeave(peerId: PeerID) {
        if (frozen) return
        _peers.update { it - peerId }
    }

    /**
     * Forgets the whole catalogue, pins included (identity reset). Peers reappear
     * with their next ANNOUNCE and are pinned again.
     */
    fun clear() {
        _peers.value = emptyMap()
    }

    /** Clears the direct connection when the physical link is lost. */
    fun observeLinkDisconnected(linkId: String) {
        if (frozen) return
        _peers.update { current ->
            current.mapValues { (_, peer) ->
                if (peer.directLinkId == linkId) peer.copy(directLinkId = null) else peer
            }
        }
    }

    /** Removes peers inactive for longer than [timeoutMs]. */
    fun expireInactive(timeoutMs: Long) {
        if (frozen) return
        val cutoff = nowMs() - timeoutMs
        _peers.update { it.filterValues { peer -> peer.lastSeenMs >= cutoff } }
    }

    /**
     * Picks whom to evict when the catalogue is full: the least recently seen
     * **unauthenticated** peer. `null` if every peer is authenticated — rejecting
     * the newcomer is preferable to dropping a proven identity.
     */
    private fun evictionCandidate(current: Map<PeerID, KnownPeer>): PeerID? =
        current.values
            .filterNot { it.isAuthenticated }
            .minByOrNull { it.lastSeenMs }
            ?.peerId

    /**
     * Pinned keys only "match" if they are identical or nothing was pinned yet.
     */
    private fun keysMatchPin(
        existing: KnownPeer,
        noisePublicKey: ByteArray,
        signingPublicKey: ByteArray,
    ): Boolean {
        val pinnedNoise = existing.noisePublicKey
        val pinnedSigning = existing.signingPublicKey
        if (pinnedNoise != null && !pinnedNoise.contentEquals(noisePublicKey)) return false
        if (pinnedSigning != null && !pinnedSigning.contentEquals(signingPublicKey)) return false
        return true
    }

    companion object {
        /**
         * Cap on peers in the catalogue. A real BLE mesh does not go beyond tens of
         * visible nodes; the margin is wide enough not to get in the way and small
         * enough that the map is not a memory-exhaustion vector.
         */
        const val DEFAULT_MAX_PEERS = 512
    }
}
