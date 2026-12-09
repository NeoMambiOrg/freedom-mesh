// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.transport

import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * In-memory virtual network for end-to-end mesh tests. Creates N logical
 * `Transport`s with any topology (line, ring, full mesh, etc.) and connects
 * them directly — no hardware, deterministic under coroutine test dispatchers.
 *
 * Every node has an `id` that acts as the `linkId` from its neighbours' point
 * of view. When A sends to B, B receives the frame with `linkId = "A"`.
 *
 * Usage:
 *  ```
 *  val net = InMemoryNet()
 *  val a = net.createNode("A")
 *  val b = net.createNode("B")
 *  val c = net.createNode("C")
 *  net.wire("A", "B")
 *  net.wire("B", "C")
 *  // Topology: A — B — C
 *  ```
 */
class InMemoryNet {

    private val transports = mutableMapOf<String, InMemoryTransport>()

    fun createNode(id: String): Transport {
        require(id !in transports) { "Node $id already exists" }
        val t = InMemoryTransport(id, this)
        transports[id] = t
        return t
    }

    fun wire(a: String, b: String) {
        require(a != b) { "Cannot wire a node to itself" }
        val ta = transports[a] ?: error("Unknown node $a")
        val tb = transports[b] ?: error("Unknown node $b")
        ta.connect(b)
        tb.connect(a)
    }

    fun disconnect(a: String, b: String) {
        transports[a]?.disconnect(b)
        transports[b]?.disconnect(a)
    }

    internal suspend fun deliverFromTo(fromId: String, toId: String, bytes: ByteArray) {
        transports[toId]?.receive(fromId, bytes)
    }
}

class InMemoryTransport internal constructor(
    val id: String,
    private val net: InMemoryNet,
) : Transport {

    private val _incoming = MutableSharedFlow<TransportFrame>(extraBufferCapacity = 256)
    override val incoming: SharedFlow<TransportFrame> = _incoming.asSharedFlow()

    private val _connectedLinks = MutableStateFlow<Set<String>>(emptySet())
    override val connectedLinks: StateFlow<Set<String>> = _connectedLinks.asStateFlow()

    internal fun connect(other: String) {
        _connectedLinks.value = _connectedLinks.value + other
    }

    internal fun disconnect(other: String) {
        _connectedLinks.value = _connectedLinks.value - other
    }

    internal suspend fun receive(fromId: String, bytes: ByteArray) {
        _incoming.emit(TransportFrame(fromId, bytes.copyOf()))
    }

    override suspend fun broadcast(bytes: ByteArray, excludeLinkId: String?) {
        for (linkId in _connectedLinks.value) {
            if (linkId == excludeLinkId) continue
            net.deliverFromTo(id, linkId, bytes)
        }
    }

    override suspend fun sendTo(linkId: String, bytes: ByteArray): Boolean {
        if (linkId !in _connectedLinks.value) return false
        net.deliverFromTo(id, linkId, bytes)
        return true
    }
}
