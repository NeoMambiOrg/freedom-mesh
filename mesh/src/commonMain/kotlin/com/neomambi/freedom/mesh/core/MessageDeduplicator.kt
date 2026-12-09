// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.core

import com.neomambi.freedom.mesh.util.toHexString
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * LRU cache of the `packetId`s seen in the last [capacity] packets. Its job is
 * to stop the same broadcast from circulating through the mesh forever: the
 * first copy is processed and relayed; later ones are discarded.
 *
 * Coroutine-safe through a [Mutex]. The key is the hex of the 16-byte
 * `packetId` so `equals/hashCode` behave in a `LinkedHashSet`.
 */
class MessageDeduplicator(private val capacity: Int = 2048) {

    private val seen = LinkedHashSet<String>()
    private val mutex = Mutex()

    /** Returns `true` if [packetId] was already recorded (the caller must discard it). */
    suspend fun shouldDrop(packetId: ByteArray): Boolean = mutex.withLock {
        val key = packetId.toHexString()
        if (!seen.add(key)) {
            // Already present: refresh its LRU position
            seen.remove(key)
            seen.add(key)
            return@withLock true
        }
        while (seen.size > capacity) {
            val it = seen.iterator()
            it.next(); it.remove()
        }
        false
    }

    suspend fun size(): Int = mutex.withLock { seen.size }

    suspend fun clear() = mutex.withLock { seen.clear() }
}
