// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.core

import com.neomambi.freedom.mesh.domain.PeerID
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Cache of packets addressed to peers that are not currently visible in
 * [PeerManager]. When an `ANNOUNCE` from that peer arrives, [MeshService]
 * drains the queue and relays the packets to the mesh.
 *
 * **Intentionally short window** (90 s by default): packets carry a timestamp
 * and the receiver rejects them if the drift exceeds
 * [com.neomambi.freedom.mesh.protocol.ProtocolConstants.TIMESTAMP_PAST_TOLERANCE_MS] (2 min).
 * Keeping them longer is waste: the recipient would discard them. Longer
 * "deferred presence" needs a different mechanism (such as the internet
 * relay's mailbox) and is outside the BLE mesh's scope.
 */
class StoreAndForwardCache(
    private val maxPerRecipient: Int = 32,
    /**
     * Cap on distinct recipients in the cache. [maxPerRecipient] bounds each
     * queue, but the map key is the `recipientID` of someone else's packet that we
     * are relaying: anyone can flood us with packets addressed to invented
     * recipients and, without this cap, each one opens its own queue of up to 32
     * packets.
     */
    private val maxRecipients: Int = DEFAULT_MAX_RECIPIENTS,
    private val ttlMs: Long = 90_000L,
    private val now: () -> Long,
) {

    private data class Entry(val wireBytes: ByteArray, val storedAtMs: Long)

    private val byRecipient = HashMap<String, ArrayDeque<Entry>>()
    private val mutex = Mutex()

    suspend fun store(recipient: PeerID, wireBytes: ByteArray) = mutex.withLock {
        val key = recipient.toHex()
        if (key !in byRecipient && byRecipient.size >= maxRecipients) {
            // Evict the queue whose oldest packet has waited longest: it is the closest
            // to expiring by TTL anyway, and the one a flood would produce.
            val victim = byRecipient.entries
                .minByOrNull { (_, q) -> q.firstOrNull()?.storedAtMs ?: Long.MAX_VALUE }
                ?.key
            if (victim == null) return@withLock
            byRecipient.remove(victim)
        }
        val q = byRecipient.getOrPut(key) { ArrayDeque() }
        // FIFO bounded
        while (q.size >= maxPerRecipient) q.removeFirst()
        q.addLast(Entry(wireBytes.copyOf(), now()))
    }

    /**
     * Returns and removes the pending packets for [recipient].
     * Packets past their TTL are filtered out automatically.
     */
    suspend fun drainFor(recipient: PeerID): List<ByteArray> = mutex.withLock {
        val key = recipient.toHex()
        val q = byRecipient.remove(key) ?: return@withLock emptyList()
        val cutoff = now() - ttlMs
        q.filter { it.storedAtMs >= cutoff }.map { it.wireBytes }
    }

    /** Removes expired entries from every queue. */
    suspend fun cleanup() = mutex.withLock {
        val cutoff = now() - ttlMs
        val emptyKeys = mutableListOf<String>()
        for ((key, q) in byRecipient) {
            while (q.isNotEmpty() && q.first().storedAtMs < cutoff) q.removeFirst()
            if (q.isEmpty()) emptyKeys += key
        }
        for (k in emptyKeys) byRecipient.remove(k)
    }

    suspend fun count(): Int = mutex.withLock {
        byRecipient.values.sumOf { it.size }
    }

    /** Number of recipients with an open queue. For diagnostics and tests. */
    suspend fun recipientCount(): Int = mutex.withLock { byRecipient.size }

    companion object {
        const val DEFAULT_MAX_RECIPIENTS = 128
    }
}
