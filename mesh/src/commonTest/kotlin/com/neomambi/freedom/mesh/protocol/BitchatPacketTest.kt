// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

import com.neomambi.freedom.mesh.domain.PeerID
import com.neomambi.freedom.mesh.protocol.packets.AnnouncementPacket
import com.neomambi.freedom.mesh.protocol.packets.BitchatFilePacket
import com.neomambi.freedom.mesh.protocol.packets.FragmentPayload
import com.neomambi.freedom.mesh.protocol.packets.NoisePayload
import com.neomambi.freedom.mesh.protocol.packets.PrivateMessagePacket
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class BitchatPacketTest {

    private fun peerOf(vararg bs: Int): PeerID =
        PeerID(ByteArray(8) { i -> if (i < bs.size) (bs[i] and 0xFF).toByte() else 0.toByte() })

    @Test
    fun broadcast_roundtrip_v2() {
        val packet = BitchatPacket.broadcast(
            type = MessageType.MESSAGE,
            senderID = peerOf(1, 2, 3, 4, 5, 6, 7, 8),
            payload = "hello mesh".encodeToByteArray(),
            ttl = 7,
            timestampMs = 1_700_000_000_000L,
        )
        val encoded = BinaryProtocol.encode(packet, compressIfBeneficial = false)
        val decoded = BinaryProtocol.decode(encoded)
        assertNotNull(decoded)
        assertEquals(packet, decoded)
        assertEquals(MessageType.MESSAGE, decoded.type)
        assertEquals(7, decoded.ttl.toInt())
        assertTrue(decoded.isBroadcast)
    }

    @Test
    fun directed_with_signature_roundtrip() {
        val sig = ByteArray(64) { it.toByte() }
        val packet = BitchatPacket(
            type = MessageType.NOISE_ENCRYPTED,
            ttl = 5,
            timestampMs = 1_700_000_001_000L,
            flags = (PacketFlags.HAS_RECIPIENT.toInt() or PacketFlags.HAS_SIGNATURE.toInt()).toByte(),
            senderID = peerOf(0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11),
            recipientID = peerOf(0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99),
            payload = ByteArray(100) { (it xor 0x33).toByte() },
            signature = sig,
        )
        val encoded = BinaryProtocol.encode(packet, compressIfBeneficial = false)
        val decoded = BinaryProtocol.decodeStrict(encoded)
        assertEquals(packet, decoded)
        assertEquals(MessageType.NOISE_ENCRYPTED, decoded.type)
        assertTrue(decoded.hasRecipient)
        assertTrue(decoded.hasSignature)
        assertContentEquals(sig, decoded.signature)
    }

    @Test
    fun source_routing_v2() {
        val packet = BitchatPacket(
            type = MessageType.MESSAGE,
            ttl = 3,
            timestampMs = 1L,
            flags = (PacketFlags.HAS_RECIPIENT.toInt() or PacketFlags.HAS_ROUTE.toInt()).toByte(),
            senderID = peerOf(1),
            recipientID = peerOf(9),
            route = listOf(peerOf(2), peerOf(3), peerOf(4)),
            payload = "hop".encodeToByteArray(),
        )
        val encoded = BinaryProtocol.encode(packet, compressIfBeneficial = false)
        val decoded = BinaryProtocol.decodeStrict(encoded)
        assertEquals(packet, decoded)
        assertEquals(3, decoded.route.size)
        assertContentEquals(peerOf(2).bytes, decoded.route[0].bytes)
    }

    @Test
    fun compression_roundtrip() {
        // Highly redundant payload to guarantee DEFLATE shrinks it.
        val payload = ByteArray(2000) { (it % 4).toByte() }
        val packet = BitchatPacket.broadcast(
            type = MessageType.MESSAGE,
            senderID = peerOf(7),
            payload = payload,
            ttl = 3,
            timestampMs = 12345L,
        )
        val encoded = BinaryProtocol.encode(packet, compressIfBeneficial = true)
        assertTrue(encoded.size < ProtocolConstants.HEADER_LEN_V2 + 8 + payload.size,
            "Compression should reduce size (got ${encoded.size})")
        val decoded = BinaryProtocol.decodeStrict(encoded)
        assertContentEquals(payload, decoded.payload)
    }

    @Test
    fun packet_id_is_stable() {
        val base = BitchatPacket.broadcast(
            type = MessageType.MESSAGE,
            senderID = peerOf(1, 2, 3, 4),
            payload = "id-test".encodeToByteArray(),
            timestampMs = 99_000L,
        )
        val id1 = base.packetId()
        val id2 = base.copy(ttl = 99).packetId()
        // The TTL is not part of the packetID → same id.
        assertContentEquals(id1, id2)
        assertEquals(16, id1.size)
    }

    @Test
    fun decode_returns_null_on_garbage() {
        assertNull(BinaryProtocol.decode(byteArrayOf(0x05, 0x77)))
    }

    @Test
    fun announce_packet_roundtrip() {
        val ann = AnnouncementPacket(
            nickname = "Ana",
            noisePublicKey = ByteArray(32) { it.toByte() },
            signingPublicKey = ByteArray(32) { (it xor 0x55).toByte() },
            directNeighbors = listOf(peerOf(1), peerOf(2), peerOf(3)),
        )
        val bytes = ann.encode()
        val decoded = AnnouncementPacket.decode(bytes)
        assertEquals(ann, decoded)
    }

    @Test
    fun private_message_roundtrip() {
        val pm = PrivateMessagePacket("uuid-123", "hello private")
        val decoded = PrivateMessagePacket.decode(pm.encode())
        assertEquals(pm, decoded)
    }

    @Test
    fun bitchat_file_packet_roundtrip() {
        val file = BitchatFilePacket(
            fileName = "test.m4a",
            mimeType = "audio/mp4",
            sizeBytes = 1234L,
            content = ByteArray(1234) { (it and 0xFF).toByte() },
        )
        val decoded = BitchatFilePacket.decode(file.encode())
        assertEquals(file, decoded)
    }

    @Test
    fun noise_payload_roundtrip() {
        val payload = NoisePayload(
            type = NoisePayload.Type.PRIVATE_MESSAGE,
            body = "encrypted-body".encodeToByteArray(),
        )
        val decoded = NoisePayload.decode(payload.encode())
        assertEquals(payload, decoded)
    }

    @Test
    fun fragment_payload_roundtrip() {
        val frag = FragmentPayload(
            fragmentID = ByteArray(8) { it.toByte() },
            index = 2,
            total = 5,
            originalType = MessageType.NOISE_ENCRYPTED,
            data = ByteArray(40) { it.toByte() },
        )
        val decoded = FragmentPayload.decode(frag.encode())
        assertEquals(frag, decoded)
    }

    @Test
    fun fragment_payload_validates_indices() {
        assertFailsWith<IllegalArgumentException> {
            FragmentPayload(
                fragmentID = ByteArray(8),
                index = 5,
                total = 5,
                originalType = MessageType.MESSAGE,
                data = ByteArray(1),
            )
        }
    }
}
