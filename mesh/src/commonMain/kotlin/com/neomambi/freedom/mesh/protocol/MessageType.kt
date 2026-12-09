// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

/**
 * Mesh packet types. The numeric values are canonical and part of the wire
 * protocol: do not change them.
 */
enum class MessageType(val value: Byte) {
    ANNOUNCE(0x01),
    MESSAGE(0x02),
    LEAVE(0x03),
    NOISE_HANDSHAKE(0x10),
    NOISE_ENCRYPTED(0x11),
    FRAGMENT(0x20),
    REQUEST_SYNC(0x21),
    FILE_TRANSFER(0x22);

    /**
     * `true` if the packet is worth caching to resend to a neighbour that asks with
     * `REQUEST_SYNC`.
     *
     * Control packets are excluded: [ANNOUNCE] and [LEAVE] are presence state with
     * a lifetime of seconds (every peer re-announces every ~10 s) and re-emitting an
     * old LEAVE would evict a peer that is still present; [REQUEST_SYNC] is the sync
     * request itself.
     */
    val isGossipable: Boolean
        get() = when (this) {
            MESSAGE, FRAGMENT, FILE_TRANSFER -> true
            ANNOUNCE, LEAVE, REQUEST_SYNC, NOISE_HANDSHAKE, NOISE_ENCRYPTED -> false
        }

    /** User content that may travel unencrypted (and is therefore signed). */
    val isPlainContent: Boolean
        get() = this == MESSAGE || this == FILE_TRANSFER

    companion object {
        private val byValue = entries.associateBy { it.value }
        fun fromByte(b: Byte): MessageType? = byValue[b]
    }
}
