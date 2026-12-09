// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.transport

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

/**
 * Combines several `Transport`s (BLE + relay) into one.
 *
 *  - `incoming` = union of every child transport's `incoming`. Each frame's
 *    `linkId` keeps the namespace of its source transport (BLE uses
 *    `c:`/`p:`, the relay uses `relay:`), so the upper layer can tell the
 *    source apart and apply `excludeLinkId` correctly when relaying.
 *
 *  - `connectedLinks` = union of all children.
 *
 *  - `broadcast(bytes, excludeLinkId)` is sent to ALL children in parallel.
 *    Each child decides what to do with `excludeLinkId` (BLE skips one
 *    specific link; the relay skips if `excludeLinkId` starts with `relay:`).
 *
 *  - `sendTo(linkId, bytes)`: routed to the child whose namespace matches,
 *    detected by the `linkId` prefix. Any transport may accept; the first one
 *    that returns true wins.
 *
 * This class knows nothing about the mesh protocol — only bytes and linkIds.
 */
class CompositeMeshTransport(
    private val children: List<Transport>,
    scope: CoroutineScope,
) : Transport {

    private val _incoming = MutableSharedFlow<TransportFrame>(extraBufferCapacity = 512)
    override val incoming: SharedFlow<TransportFrame> = _incoming.asSharedFlow()

    private val _connectedLinks = MutableStateFlow<Set<String>>(emptySet())
    override val connectedLinks: StateFlow<Set<String>> = _connectedLinks.asStateFlow()

    init {
        // Pipe every child's incoming into the merged flow.
        for (child in children) {
            scope.launch { child.incoming.collect { _incoming.tryEmit(it) } }
        }
        // Keep connectedLinks as the union of the children.
        scope.launch {
            combineLinks(children.map { it.connectedLinks }).collect { _connectedLinks.value = it }
        }
    }

    override suspend fun broadcast(bytes: ByteArray, excludeLinkId: String?) {
        // In parallel to every child. Each one decides internally what to do with
        // its own set of links.
        for (child in children) {
            runCatching { child.broadcast(bytes, excludeLinkId) }
        }
    }

    override suspend fun sendTo(linkId: String, bytes: ByteArray): Boolean {
        for (child in children) {
            if (runCatching { child.sendTo(linkId, bytes) }.getOrDefault(false)) return true
        }
        return false
    }

    private fun combineLinks(flows: List<StateFlow<Set<String>>>) =
        if (flows.isEmpty()) MutableStateFlow(emptySet<String>()).asStateFlow()
        else combine(flows) { arr -> arr.fold(emptySet<String>()) { acc, s -> acc + s } }
}
