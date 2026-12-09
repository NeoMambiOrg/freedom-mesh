// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

import com.neomambi.freedom.mesh.domain.PeerID
import com.neomambi.freedom.mesh.core.RecentPacketStore
import com.neomambi.freedom.mesh.protocol.packets.AnnouncementPacket
import com.neomambi.freedom.mesh.protocol.packets.FragmentPayload
import com.neomambi.freedom.mesh.protocol.Tlv
import com.neomambi.freedom.mesh.protocol.TlvEntry
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Receive-side size caps: decoder, reassembly and sync store. */
class PayloadLimitsTest {

    private val sender = PeerID(ByteArray(8) { 7 })

    private fun packet(type: MessageType, size: Int) = BitchatPacket.broadcast(
        type = type,
        senderID = sender,
        // High-entropy bytes: compression must not shrink them.
        payload = ByteArray(size) { i -> ((i * 1103515245 + 12345) ushr 7).toByte() },
        ttl = 3,
        timestampMs = 1_000L,
    )

    @Test
    fun control_packet_over_its_cap_is_rejected_by_decoder() {
        val wire = BinaryProtocol.encode(packet(MessageType.ANNOUNCE, PacketPayloadLimits.MAX_CONTROL_BYTES + 1))
        assertNull(BinaryProtocol.decode(wire))
    }

    @Test
    fun message_within_cap_still_decodes() {
        val wire = BinaryProtocol.encode(packet(MessageType.MESSAGE, 4_000))
        assertNotNull(BinaryProtocol.decode(wire))
    }

    @Test
    fun oversized_fragment_data_is_ignored() {
        val fm = FragmentManager(now = { 0L })
        val f = FragmentPayload(ByteArray(8), 0, 2, MessageType.MESSAGE, ByteArray(PacketPayloadLimits.MAX_FRAGMENT_DATA_BYTES + 1))
        assertNull(fm.accept(sender, f))
        assertEquals(0, fm.pendingCount())
    }

    @Test
    fun open_assemblies_are_bounded_and_oldest_is_evicted() {
        var now = 0L
        val fm = FragmentManager(now = { now }, maxAssemblies = 4)
        repeat(10) { i ->
            now = i.toLong()
            fm.accept(sender, FragmentPayload(ByteArray(8) { i.toByte() }, 0, 3, MessageType.MESSAGE, ByteArray(10)))
        }
        assertEquals(4, fm.pendingCount())
        assertEquals(40L, fm.bufferedBytes())
    }

    @Test
    fun redelivered_fragment_is_not_counted_twice() {
        val fm = FragmentManager(now = { 0L })
        val f = FragmentPayload(ByteArray(8), 0, 3, MessageType.MESSAGE, ByteArray(100))
        fm.accept(sender, f)
        fm.accept(sender, f)
        assertEquals(100L, fm.bufferedBytes())
    }

    @Test
    fun assembly_growing_past_the_type_cap_is_dropped() {
        val fm = FragmentManager(now = { 0L })
        val id = ByteArray(8) { 1 }
        // An ANNOUNCE cannot exceed ~8 KiB: three 4 KiB fragments go over it.
        val chunk = ByteArray(PacketPayloadLimits.MAX_FRAGMENT_DATA_BYTES)
        assertNull(fm.accept(sender, FragmentPayload(id, 0, 4, MessageType.ANNOUNCE, chunk)))
        assertNull(fm.accept(sender, FragmentPayload(id, 1, 4, MessageType.ANNOUNCE, chunk)))
        assertNull(fm.accept(sender, FragmentPayload(id, 2, 4, MessageType.ANNOUNCE, chunk)))
        // The fragment that exceeds the cap is rejected without storing it; the
        // existing set is kept (the timeout collects it) so a foreign fragment cannot
        // take down a legitimate reassembly.
        assertEquals(1, fm.pendingCount())
        assertEquals(2L * chunk.size, fm.bufferedBytes())
    }

    @Test
    fun recent_packet_store_is_bounded_by_bytes() = runTest {
        val store = RecentPacketStore(capacity = 100, maxBytes = 1_000)
        repeat(10) { i -> store.add(ByteArray(16) { i.toByte() }, ByteArray(300)) }
        assertTrue(store.byteSize() <= 1_000)
        assertEquals(3, store.size())
        // What remains is the most recent.
        assertEquals(9, store.snapshotIds().last()[0].toInt())
    }

    @Test
    fun announce_capabilities_round_trip_and_default_to_zero() {
        val noise = ByteArray(32) { 1 }
        val signing = ByteArray(32) { 2 }
        val withCaps = AnnouncementPacket("a", noise, signing, capabilities = AnnouncementPacket.CAP_SIGNED_PUBLIC)
        assertEquals(AnnouncementPacket.CAP_SIGNED_PUBLIC, AnnouncementPacket.decode(withCaps.encode()).capabilities)

        // Announce from an older client: no TLV 0x05.
        val legacy = AnnouncementPacket("a", noise, signing)
        assertEquals(0, AnnouncementPacket.decode(legacy.encode()).capabilities)
        assertEquals(legacy.encode().size, Tlv.encode8(
            listOf(TlvEntry(0x01, "a".encodeToByteArray()), TlvEntry(0x02, noise), TlvEntry(0x03, signing)),
        ).size, "without capabilities the announce is identical to before")
    }
}
