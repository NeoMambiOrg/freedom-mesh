// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.core

import com.neomambi.freedom.mesh.crypto.KeyPair
import com.neomambi.freedom.mesh.crypto.noise.NoiseSessionManager
import com.neomambi.freedom.mesh.domain.PeerID
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Bounds of the maps keyed by sender-chosen identifiers (`senderID`,
 * `recipientID`) and key pinning in [PeerManager].
 *
 * All these maps are fed by unauthenticated packets, so without a cap they are
 * memory-exhaustion vectors: spraying the mesh with random IDs is enough.
 */
class PeerCatalogBoundsTest {

    private fun peer(n: Int): PeerID =
        PeerID(ByteArray(8) { i -> if (i == 0) (n and 0xFF).toByte() else (n shr 8).toByte() })

    private fun keys(n: Int) = ByteArray(32) { (n + it).toByte() }

    // ---------- pinning ----------

    @Test
    fun announce_with_different_signing_key_is_rejected() {
        val pm = PeerManager(nowMs = { 1_000L })
        val first = pm.observeAnnounce(peer(1), "one", keys(10), keys(20), linkId = "l1")
        assertEquals(PeerManager.AnnounceResult.ACCEPTED_NEW, first)

        val second = pm.observeAnnounce(peer(1), "impostor", keys(10), keys(99), linkId = "l1")
        assertEquals(PeerManager.AnnounceResult.REJECTED_KEY_MISMATCH, second)
        assertTrue(
            pm.pinnedSigningKey(peer(1)).contentEquals(keys(20)),
            "the pinned key must not change",
        )
        assertEquals("one", pm.peers.value[peer(1)]?.nickname, "nor the rest of the record")
    }

    @Test
    fun announce_with_different_noise_key_is_rejected() {
        val pm = PeerManager(nowMs = { 1_000L })
        pm.observeAnnounce(peer(1), "one", keys(10), keys(20), linkId = "l1")
        val second = pm.observeAnnounce(peer(1), "impostor", keys(77), keys(20), linkId = "l1")
        assertEquals(PeerManager.AnnounceResult.REJECTED_KEY_MISMATCH, second)
        assertTrue(pm.pinnedNoiseKey(peer(1)).contentEquals(keys(10)))
    }

    @Test
    fun repeated_announce_with_same_keys_refreshes() {
        var now = 1_000L
        val pm = PeerManager(nowMs = { now })
        pm.observeAnnounce(peer(1), "one", keys(10), keys(20), linkId = "l1")
        now = 5_000L
        val again = pm.observeAnnounce(peer(1), "one again", keys(10), keys(20), linkId = "l2")
        assertEquals(PeerManager.AnnounceResult.ACCEPTED_REFRESH, again)
        assertEquals(5_000L, pm.peers.value[peer(1)]?.lastSeenMs)
        assertEquals("one again", pm.peers.value[peer(1)]?.nickname)
    }

    /** A QR code scanned in person may replace the pin. */
    @Test
    fun trusted_seed_replaces_the_pin() {
        val pm = PeerManager(nowMs = { 1_000L })
        pm.observeAnnounce(peer(1), "from the network", keys(10), keys(20), linkId = "l1")
        val trusted = pm.observeAnnounce(
            peer(1), "from QR", keys(10), keys(55), linkId = null, trusted = true,
        )
        assertTrue(trusted.accepted)
        assertTrue(pm.pinnedSigningKey(peer(1)).contentEquals(keys(55)))
    }

    @Test
    fun announce_never_marks_authenticated() {
        val pm = PeerManager(nowMs = { 1_000L })
        pm.observeAnnounce(peer(1), "one", keys(10), keys(20), linkId = "l1")
        assertFalse(pm.peers.value[peer(1)]!!.isAuthenticated)

        pm.markAuthenticated(peer(1))
        assertTrue(pm.peers.value[peer(1)]!!.isAuthenticated)

        // A later announce must not erase authentication already proven.
        pm.observeAnnounce(peer(1), "one", keys(10), keys(20), linkId = "l1")
        assertTrue(pm.peers.value[peer(1)]!!.isAuthenticated)
    }

    @Test
    fun mark_authenticated_ignores_unknown_peer() {
        val pm = PeerManager(nowMs = { 1_000L })
        pm.markAuthenticated(peer(42))
        assertTrue(pm.peers.value.isEmpty(), "must not invent entries without a prior ANNOUNCE")
    }

    // ---------- capacity ----------

    @Test
    fun peer_catalog_is_bounded_and_evicts_stalest_unauthenticated() {
        var now = 0L
        val pm = PeerManager(nowMs = { now }, maxPeers = 3)
        repeat(3) { i ->
            now = (i + 1) * 1_000L
            pm.observeAnnounce(peer(i), "p$i", keys(i), keys(i + 50), linkId = "l$i")
        }
        assertEquals(3, pm.peers.value.size)

        now = 10_000L
        val result = pm.observeAnnounce(peer(9), "new", keys(9), keys(59), linkId = "l9")
        assertEquals(PeerManager.AnnounceResult.ACCEPTED_NEW, result)
        assertEquals(3, pm.peers.value.size, "the catalogue must not grow above the cap")
        assertFalse(peer(0) in pm.peers.value, "the least recently seen must be evicted")
        assertTrue(peer(9) in pm.peers.value)
    }

    @Test
    fun authenticated_peers_are_not_evicted_for_newcomers() {
        var now = 0L
        val pm = PeerManager(nowMs = { now }, maxPeers = 2)
        repeat(2) { i ->
            now = (i + 1) * 1_000L
            pm.observeAnnounce(peer(i), "p$i", keys(i), keys(i + 50), linkId = "l$i")
            pm.markAuthenticated(peer(i))
        }

        now = 10_000L
        val result = pm.observeAnnounce(peer(9), "new", keys(9), keys(59), linkId = "l9")
        assertEquals(PeerManager.AnnounceResult.REJECTED_CAPACITY, result)
        assertEquals(2, pm.peers.value.size)
        assertTrue(peer(0) in pm.peers.value, "a proven identity is not dropped for a stranger")
    }

    // ---------- Noise sessions ----------

    @Test
    fun noise_session_map_is_bounded() {
        val kp = KeyPair(ByteArray(32) { 1 }, ByteArray(32) { 2 })
        val manager = NoiseSessionManager(maxSessions = 4, nowMs = { 0L }) { kp }
        repeat(20) { i -> manager.getOrCreate(peer(i)) }
        assertEquals(4, manager.size, "the session map must respect the cap")
    }

    @Test
    fun noise_session_eviction_is_least_recently_used() {
        val kp = KeyPair(ByteArray(32) { 1 }, ByteArray(32) { 2 })
        val manager = NoiseSessionManager(maxSessions = 3, nowMs = { 0L }) { kp }
        manager.getOrCreate(peer(1))
        manager.getOrCreate(peer(2))
        manager.getOrCreate(peer(3))
        // Refresh 1 and 2; 3 becomes the least recently used.
        manager.get(peer(1))
        manager.get(peer(2))

        manager.getOrCreate(peer(4))
        assertEquals(3, manager.size)
        assertTrue(manager.get(peer(1)) != null)
        assertTrue(manager.get(peer(2)) != null)
        assertTrue(manager.get(peer(3)) == null, "the least used must be the one evicted")
        assertTrue(manager.get(peer(4)) != null)
    }

    // ---------- store-and-forward ----------

    @Test
    fun store_and_forward_recipients_are_bounded() = runTest {
        var now = 0L
        val cache = StoreAndForwardCache(maxRecipients = 5, now = { now })
        repeat(40) { i ->
            now = i.toLong() * 10
            cache.store(peer(i), byteArrayOf(1, 2, 3))
        }
        assertEquals(5, cache.recipientCount(), "the number of open queues must be bounded")
    }

    @Test
    fun store_and_forward_keeps_per_recipient_cap() = runTest {
        val cache = StoreAndForwardCache(maxPerRecipient = 4, now = { 0L })
        repeat(20) { cache.store(peer(1), byteArrayOf(it.toByte())) }
        assertEquals(4, cache.count())
    }
}
