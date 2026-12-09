// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.core

import com.neomambi.freedom.mesh.protocol.ProtocolConstants
import com.neomambi.freedom.mesh.util.toHexString
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Sliding window with the `packetId` + wire bytes of the last broadcasts seen.
 *
 *  - Input to the GCS filter used by gossip sync.
 *  - Storage of wire bytes to answer sync requests: when a peer asks for the
 *    packets it is missing after comparing our GCS filter, we can resend them
 *    byte for byte.
 *
 * Bounded to [capacity] entries and [maxBytes] of wire bytes, FIFO: with only
 * a count limit, a hundred large packets kept several MB alive, which were
 * also resent in full to every neighbour asking for sync. Not persisted across
 * restarts.
 */
class RecentPacketStore(
    private val capacity: Int = ProtocolConstants.RECENT_PACKETS_FOR_SYNC,
    private val maxBytes: Long = DEFAULT_MAX_BYTES,
) {

    data class Entry(val packetId: ByteArray, val wireBytes: ByteArray) {
        override fun equals(other: Any?): Boolean = other is Entry &&
            packetId.contentEquals(other.packetId) && wireBytes.contentEquals(other.wireBytes)
        override fun hashCode(): Int = packetId.contentHashCode() * 31 + wireBytes.contentHashCode()
    }

    private val order = ArrayDeque<String>()
    private val byHex = HashMap<String, Entry>()
    private val mutex = Mutex()
    private var totalBytes = 0L

    /**
     * Adds a (packetId, wireBytes) pair. No-op if it already exists.
     * For backwards compatibility with tests that only record the id, [wireBytes]
     * may be empty — such an entry cannot be resent.
     */
    suspend fun add(packetId: ByteArray, wireBytes: ByteArray = ByteArray(0)) = mutex.withLock {
        val key = packetId.toHexString()
        if (key in byHex) return@withLock
        // A packet that alone uses up the whole budget is not kept for sync: it would
        // evict everything else.
        if (wireBytes.size > maxBytes) return@withLock
        byHex[key] = Entry(packetId.copyOf(), wireBytes.copyOf())
        order.addLast(key)
        totalBytes += wireBytes.size
        while (order.size > capacity || totalBytes > maxBytes) {
            val removed = order.removeFirst()
            byHex.remove(removed)?.let { totalBytes -= it.wireBytes.size }
        }
    }

    suspend fun snapshotIds(): List<ByteArray> = mutex.withLock {
        order.mapNotNull { byHex[it]?.packetId?.copyOf() }
    }

    suspend fun snapshotEntries(): List<Entry> = mutex.withLock {
        order.mapNotNull { byHex[it] }.map { Entry(it.packetId.copyOf(), it.wireBytes.copyOf()) }
    }

    /** Compatibility alias of [snapshotIds]. */
    suspend fun snapshot(): List<ByteArray> = snapshotIds()

    suspend fun size(): Int = mutex.withLock { order.size }

    /** Empties the window (identity reset: it holds what was signed with the old identity). */
    suspend fun clear() = mutex.withLock {
        order.clear()
        byHex.clear()
        totalBytes = 0L
    }

    suspend fun byteSize(): Long = mutex.withLock { totalBytes }

    companion object {
        const val DEFAULT_MAX_BYTES = 256L * 1024
    }
}
