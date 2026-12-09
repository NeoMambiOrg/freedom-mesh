// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.protocol

import com.neomambi.freedom.mesh.crypto.NoisePrimitives
import com.neomambi.freedom.mesh.domain.PeerID
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Contract of [PacketSigning]: what invalidates a signature and — just as
 * important — what must not.
 */
class PacketSigningTest {

    private val seed = ByteArray(32) { it.toByte() }
    private val publicKey = NoisePrimitives.ed25519PublicKeyFromSeed(seed)

    private val otherSeed = ByteArray(32) { (it + 77).toByte() }
    private val otherPublicKey = NoisePrimitives.ed25519PublicKeyFromSeed(otherSeed)

    private fun peer(b: Int) = PeerID(ByteArray(8) { b.toByte() })

    private fun packet(
        type: MessageType = MessageType.ANNOUNCE,
        payload: ByteArray = byteArrayOf(1, 2, 3),
        ttl: Byte = ProtocolConstants.DEFAULT_TTL,
        timestampMs: Long = 1_000L,
        sender: PeerID = peer(0xAA),
    ) = BitchatPacket.broadcast(
        type = type,
        senderID = sender,
        payload = payload,
        ttl = ttl,
        timestampMs = timestampMs,
    )

    @Test
    fun sign_then_verify_succeeds() {
        val signed = PacketSigning.sign(packet(), seed)
        assertTrue(signed.hasSignature, "signing must set HAS_SIGNATURE")
        assertEquals(ProtocolConstants.SIGNATURE_SIZE, signed.signature?.size)
        assertTrue(PacketSigning.verify(signed, publicKey))
    }

    @Test
    fun verify_fails_with_wrong_key() {
        val signed = PacketSigning.sign(packet(), seed)
        assertFalse(PacketSigning.verify(signed, otherPublicKey))
    }

    @Test
    fun verify_fails_without_signature() {
        assertFalse(PacketSigning.verify(packet(), publicKey))
    }

    @Test
    fun verify_fails_with_null_key() {
        val signed = PacketSigning.sign(packet(), seed)
        assertFalse(PacketSigning.verify(signed, null))
    }

    /**
     * Every relay decrements the TTL. If the signature covered it, the packet
     * would stop validating on the first hop and ANNOUNCE/LEAVE would never get
     * past direct neighbours.
     */
    @Test
    fun ttl_decrement_does_not_invalidate_signature() {
        val signed = PacketSigning.sign(packet(ttl = 7), seed)
        val relayed = signed.decrementTtl()
        assertEquals(6, relayed.ttl.toInt() and 0xFF)
        assertTrue(PacketSigning.verify(relayed, publicKey), "relaying must not break the signature")
    }

    @Test
    fun payload_tamper_invalidates_signature() {
        val signed = PacketSigning.sign(packet(payload = byteArrayOf(1, 2, 3)), seed)
        val tampered = signed.copy(payload = byteArrayOf(1, 2, 4))
        assertFalse(PacketSigning.verify(tampered, publicKey))
    }

    @Test
    fun sender_tamper_invalidates_signature() {
        val signed = PacketSigning.sign(packet(sender = peer(0xAA)), seed)
        val tampered = signed.copy(senderID = peer(0xBB))
        assertFalse(PacketSigning.verify(tampered, publicKey))
    }

    @Test
    fun timestamp_tamper_invalidates_signature() {
        val signed = PacketSigning.sign(packet(timestampMs = 1_000L), seed)
        val tampered = signed.copy(timestampMs = 2_000L)
        assertFalse(PacketSigning.verify(tampered, publicKey))
    }

    /**
     * A signed ANNOUNCE must not be reinterpretable as a LEAVE: the type is part
     * of the preimage precisely so a control packet's signature cannot serve for
     * another.
     */
    @Test
    fun type_tamper_invalidates_signature() {
        val signed = PacketSigning.sign(packet(type = MessageType.ANNOUNCE), seed)
        val tampered = signed.copy(type = MessageType.LEAVE)
        assertFalse(PacketSigning.verify(tampered, publicKey))
    }

    @Test
    fun signature_survives_wire_roundtrip() {
        val signed = PacketSigning.sign(packet(), seed)
        val decoded = BinaryProtocol.decode(BinaryProtocol.encode(signed))
        assertTrue(decoded != null)
        assertTrue(PacketSigning.verify(decoded, publicKey), "the signature must survive encode/decode")
    }

    /**
     * A payload above the compression threshold is compressed on serialisation and
     * inflated on read. The signature covers the logical payload, so it must still
     * validate on the other side.
     */
    @Test
    fun signature_survives_wire_roundtrip_with_compression() {
        val compressible = ByteArray(ProtocolConstants.PAYLOAD_COMPRESSION_MIN * 4) { 0x41 }
        val signed = PacketSigning.sign(packet(payload = compressible), seed)
        val wire = BinaryProtocol.encode(signed)
        val decoded = BinaryProtocol.decode(wire)
        assertTrue(decoded != null)
        assertTrue(decoded.isCompressed.not(), "decode must leave the payload already inflated")
        assertTrue(PacketSigning.verify(decoded, publicKey))
    }

    /** The TTL cap is applied in the codec so it never enters the pipeline. */
    @Test
    fun decode_rejects_ttl_above_max() {
        val overTtl = packet(ttl = 0xFF.toByte())
        assertNull(
            BinaryProtocol.decode(BinaryProtocol.encode(overTtl)),
            "a TTL of 255 must be rejected when decoding",
        )
    }

    @Test
    fun decode_accepts_ttl_at_max() {
        val atMax = packet(ttl = ProtocolConstants.MAX_TTL)
        val decoded = BinaryProtocol.decode(BinaryProtocol.encode(atMax))
        assertTrue(decoded != null, "exactly MAX_TTL is valid")
        assertEquals(ProtocolConstants.MAX_TTL, decoded.ttl)
    }
}
