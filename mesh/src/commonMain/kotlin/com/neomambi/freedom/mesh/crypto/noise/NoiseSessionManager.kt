// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto.noise

import com.neomambi.freedom.mesh.crypto.KeyPair
import com.neomambi.freedom.mesh.domain.PeerID
import com.neomambi.freedom.mesh.platform.Logger

private const val LOG_TAG = "NoiseSessionManager"

/**
 * Keeps one [NoiseSession] per peer we are talking to (or trying to). Sessions
 * are created lazily on the first outgoing private message or the first
 * incoming NOISE_HANDSHAKE.
 *
 * NOT coroutine-safe: calls are serialised by
 * [com.neomambi.freedom.mesh.core.MeshService], which has its own scope.
 *
 * ## Capacity
 *
 * The map is bounded ([maxSessions]) because its key is the `senderID` of an
 * incoming packet, chosen by the sender. Each new entry also costs X25519 work,
 * so without a cap an attacker could force unlimited session creation with
 * handshake packets and random senderIDs.
 *
 * Eviction is LRU on last use and prefers victims **without a completed
 * handshake**: an established session is a live conversation and dropping it
 * costs a visible re-handshake, whereas half-open sessions are exactly what
 * the abuse produces.
 */
class NoiseSessionManager(
    private val maxSessions: Int = DEFAULT_MAX_SESSIONS,
    private val nowMs: () -> Long = { 0L },
    private val getLocalStatic: () -> KeyPair,
) {

    private class Tracked(val session: NoiseSession, var lastUsedMs: Long, var seq: Long)

    private val sessions = mutableMapOf<String, Tracked>()

    /**
     * Monotonic access counter. It is the eviction criterion when the clock does
     * not advance between two accesses — the normal case in tests, where `nowMs` is
     * constant, and also within the same millisecond in production.
     */
    private var accessCounter = 0L

    fun getOrCreate(peer: PeerID): NoiseSession {
        val key = peer.toHex()
        sessions[key]?.let { return touch(it).session }
        evictIfNeeded()
        val tracked = Tracked(NoiseSession(getLocalStatic()), nowMs(), ++accessCounter)
        sessions[key] = tracked
        return tracked.session
    }

    fun get(peer: PeerID): NoiseSession? = sessions[peer.toHex()]?.let { touch(it).session }

    fun remove(peer: PeerID) {
        sessions.remove(peer.toHex())
    }

    fun clear() {
        sessions.clear()
    }

    fun activePeers(): Set<String> = sessions.keys.toSet()

    /** Number of live sessions. Exposed for diagnostics and tests. */
    val size: Int get() = sessions.size

    private fun touch(tracked: Tracked): Tracked {
        tracked.lastUsedMs = nowMs()
        tracked.seq = ++accessCounter
        return tracked
    }

    private fun evictIfNeeded() {
        if (sessions.size < maxSessions) return
        val victim = victimKey() ?: return
        sessions.remove(victim)
        Logger.warn(
            LOG_TAG,
            "Noise session limit reached ($maxSessions); evicted $victim",
        )
    }

    /**
     * First looks for the least recently used session that is not established;
     * if all are established, falls back to the least recently used established one.
     */
    private fun victimKey(): String? {
        val comparator = compareBy<Map.Entry<String, Tracked>> { it.value.seq }
        return sessions.entries.filter { !it.value.session.isEstablished }.minWithOrNull(comparator)?.key
            ?: sessions.entries.minWithOrNull(comparator)?.key
    }

    companion object {
        /**
         * Cap on simultaneous Noise sessions. Far above any real BLE mesh (tens of
         * visible nodes) and low enough that the map is not an exhaustion vector.
         */
        const val DEFAULT_MAX_SESSIONS = 256
    }
}
