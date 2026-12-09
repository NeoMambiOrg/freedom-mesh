// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

import com.neomambi.freedom.mesh.domain.PeerID
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class FragmentManagerTest {

    private fun peer(b: Int) = PeerID(ByteArray(8) { b.toByte() })

    /**
     * High-entropy payload: keeps DEFLATE from shrinking it below the
     * fragmentation threshold.
     */
    private fun highEntropyPayload(size: Int, seed: Int): ByteArray {
        var state = seed.toLong() and 0xFFFFFFFFL
        return ByteArray(size) {
            state = (state * 1103515245L + 12345L) and 0x7FFFFFFFL
            ((state ushr 16) and 0xFF).toByte()
        }
    }

    @Test
    fun chunk_and_reassemble_in_order() {
        var clock = 0L
        val manager = FragmentManager(now = { clock })
        val sender = peer(1)
        val original = BitchatPacket.broadcast(
            type = MessageType.MESSAGE,
            senderID = sender,
            payload = highEntropyPayload(900, seed = 11),
            timestampMs = 0L,
        )
        val fragments = manager.fragment(original, wireSizeForLayer = 200)
        // Before the last one, all null.
        for (i in 0 until fragments.size - 1) {
            assertNull(manager.accept(sender, fragments[i]))
        }
        val result = manager.accept(sender, fragments.last())
        assertNotNull(result)
        assertEquals(MessageType.MESSAGE, result.originalType)
        // The reassembled payload is the original's encoded form (byte-for-byte identical).
        assertContentEquals(BinaryProtocol.encode(original), result.payload)
        assertEquals(0, manager.pendingCount())
    }

    @Test
    fun reassemble_out_of_order() {
        var clock = 0L
        val manager = FragmentManager(now = { clock })
        val sender = peer(2)
        val original = BitchatPacket.broadcast(
            type = MessageType.MESSAGE,
            senderID = sender,
            payload = highEntropyPayload(800, seed = 7),
            timestampMs = 0L,
        )
        val fragments = manager.fragment(original, wireSizeForLayer = 200).reversed()
        var assembled: ReassembledFragment? = null
        for (f in fragments) {
            assembled = manager.accept(sender, f) ?: assembled
        }
        assertNotNull(assembled)
        assertContentEquals(BinaryProtocol.encode(original), assembled.payload)
    }

    @Test
    fun cleanup_expires_stale_assemblies() {
        var clock = 0L
        val manager = FragmentManager(
            now = { clock },
            reassemblyTimeoutMs = 1_000L,
        )
        val sender = peer(3)
        val original = BitchatPacket.broadcast(
            type = MessageType.MESSAGE,
            senderID = sender,
            payload = highEntropyPayload(500, seed = 13),
            timestampMs = 0L,
        )
        val fragments = manager.fragment(original, wireSizeForLayer = 200)
        manager.accept(sender, fragments.first())
        assertEquals(1, manager.pendingCount())
        clock = 2_000L
        manager.cleanup()
        assertEquals(0, manager.pendingCount())
    }

    private fun fragmentsOf(manager: FragmentManager, sender: PeerID, seed: Int): Pair<BitchatPacket, List<com.neomambi.freedom.mesh.protocol.packets.FragmentPayload>> {
        val original = BitchatPacket.broadcast(
            type = MessageType.MESSAGE,
            senderID = sender,
            payload = highEntropyPayload(900, seed = seed),
            timestampMs = 0L,
        )
        return original to manager.fragment(original, wireSizeForLayer = 200)
    }

    @Test
    fun conflicting_header_is_rejected_without_destroying_the_assembly() {
        val manager = FragmentManager(now = { 0L })
        val sender = peer(4)
        val (original, fragments) = fragmentsOf(manager, sender, seed = 21)
        assertNull(manager.accept(sender, fragments[0]))
        // Fragment injected with the same id but a different total and type.
        val forged = fragments[1].copy(total = fragments[1].total + 3)
        assertNull(manager.accept(sender, forged))
        assertNull(manager.accept(sender, fragments[1].copy(originalType = MessageType.ANNOUNCE)))
        assertEquals(1, manager.pendingCount())

        var assembled: ReassembledFragment? = null
        for (f in fragments.drop(1)) assembled = manager.accept(sender, f) ?: assembled
        assertNotNull(assembled, "the legitimate reassembly still completes")
        assertContentEquals(BinaryProtocol.encode(original), assembled.payload)
    }

    @Test
    fun duplicate_index_with_different_bytes_does_not_replace_held_bytes() {
        val manager = FragmentManager(now = { 0L })
        val sender = peer(5)
        val (original, fragments) = fragmentsOf(manager, sender, seed = 33)
        assertNull(manager.accept(sender, fragments[0]))
        val tampered = fragments[0].copy(data = ByteArray(fragments[0].data.size) { 0x42 })
        assertNull(manager.accept(sender, tampered))
        // An identical duplicate is still normal on a mesh.
        assertNull(manager.accept(sender, fragments[0]))

        var assembled: ReassembledFragment? = null
        for (f in fragments.drop(1)) assembled = manager.accept(sender, f) ?: assembled
        assertNotNull(assembled)
        assertContentEquals(BinaryProtocol.encode(original), assembled.payload)
    }

    @Test
    fun oversized_fragment_does_not_destroy_an_assembly_it_did_not_start() {
        val manager = FragmentManager(now = { 0L })
        val sender = peer(6)
        val id = ByteArray(8) { 9 }
        val chunk = ByteArray(PacketPayloadLimits.MAX_FRAGMENT_DATA_BYTES) { 1 }
        val limit = PacketPayloadLimits.maxEncodedBytes(MessageType.ANNOUNCE)
        val parts = (limit / chunk.size) + 2
        val f0 = com.neomambi.freedom.mesh.protocol.packets.FragmentPayload(id, 0, parts, MessageType.ANNOUNCE, chunk)
        assertNull(manager.accept(sender, f0))
        // Fill until the next fragment would exceed the type's cap.
        var index = 1
        while ((index + 1L) * chunk.size <= limit) {
            assertNull(manager.accept(sender, f0.copy(index = index)))
            index++
        }
        val held = manager.bufferedBytes()
        assertNull(manager.accept(sender, f0.copy(index = index)))
        assertEquals(1, manager.pendingCount(), "the existing set is kept")
        assertEquals(held, manager.bufferedBytes(), "the rejected fragment is not stored")
    }
}
