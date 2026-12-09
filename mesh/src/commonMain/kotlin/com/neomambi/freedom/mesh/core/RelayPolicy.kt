// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.core

import com.neomambi.freedom.mesh.domain.PeerID
import com.neomambi.freedom.mesh.protocol.BitchatPacket
import com.neomambi.freedom.mesh.protocol.ProtocolConstants

/**
 * Minimal rules to decide whether a packet must be relayed and with which TTL.
 *
 * No adaptive TTL or source routing yet (the v2 header reserves `HAS_ROUTE` for
 * that).
 */
class RelayPolicy {

    /**
     * Returns `true` if [packet] must be relayed from our node.
     */
    fun shouldRelay(packet: BitchatPacket, myPeerId: PeerID): Boolean {
        val ttl = packet.ttl.toInt() and 0xFF
        if (ttl <= 1) return false                                 // TTL=0/1 ends here
        // Second TTL barrier, in addition to the rejection in
        // [com.neomambi.freedom.mesh.protocol.BinaryProtocol.decodeStrict]: packets
        // reassembled from FRAGMENTs and those injected by the internet relay also go
        // through here, and the protection must not depend on every input path using
        // the strict codec.
        if (ttl > (ProtocolConstants.MAX_TTL.toInt() and 0xFF)) return false
        if (packet.senderID == myPeerId) return false              // our own echo (loop)
        if (packet.hasRecipient && packet.recipientID == myPeerId) return false // already delivered to me
        return true
    }

    /** Decrements the TTL by 1 (minimum 0). */
    fun decrementTtl(packet: BitchatPacket, by: Int = 1): BitchatPacket =
        packet.decrementTtl(by)
}
