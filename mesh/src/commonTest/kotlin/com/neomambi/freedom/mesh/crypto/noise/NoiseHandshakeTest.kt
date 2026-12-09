// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2024-2026 Neo Mambi, LLC

package com.neomambi.freedom.mesh.crypto.noise

import com.neomambi.freedom.mesh.crypto.NoisePrimitives
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * End-to-end round trip of the Noise XX handshake. Every test wraps the first
 * call that needs X25519 in `requireImpl`, so a platform without an
 * implementation is skipped instead of failing.
 */
class NoiseHandshakeTest {

    private fun <T> requireImpl(block: () -> T): T? = try {
        block()
    } catch (e: NotImplementedError) {
        null
    }

    @Test
    fun xx_full_handshake_roundtrip() {
        val aliceKeys = requireImpl { NoisePrimitives.x25519GenerateKeyPair() } ?: return
        val bobKeys = NoisePrimitives.x25519GenerateKeyPair()

        val alice = HandshakeState.initiator(aliceKeys)
        val bob = HandshakeState.responder(bobKeys)

        // Message 1: alice -> bob (e)
        val m1 = alice.writeMessage(payload = "hello".encodeToByteArray())
        assertNull(m1.transport, "Transport only appears after message 3")
        val r1 = bob.readMessage(m1.message)
        assertContentEquals("hello".encodeToByteArray(), r1.message)
        assertNull(r1.transport)

        // Message 2: bob -> alice (e, ee, s, es)
        val m2 = bob.writeMessage(payload = "hello from bob".encodeToByteArray())
        assertNull(m2.transport)
        val r2 = alice.readMessage(m2.message)
        assertContentEquals("hello from bob".encodeToByteArray(), r2.message)
        assertNull(r2.transport)
        // Alice now knows Bob's static key
        assertContentEquals(bobKeys.publicKey, r2.remoteStaticPublicKey)

        // Message 3: alice -> bob (s, se)
        val m3 = alice.writeMessage(payload = "última".encodeToByteArray())
        assertNotNull(m3.transport, "after message 3 alice must have a transport pair")
        val r3 = bob.readMessage(m3.message)
        assertContentEquals("última".encodeToByteArray(), r3.message)
        assertNotNull(r3.transport, "after message 3 bob must have a transport pair")

        // Bob receives Alice's static key
        assertContentEquals(aliceKeys.publicKey, r3.remoteStaticPublicKey)

        // Identical handshake hash on both sides
        assertContentEquals(m3.handshakeHash, r3.handshakeHash)
        assertTrue(alice.isFinished)
        assertTrue(bob.isFinished)
    }

    @Test
    fun xx_transport_keys_match() {
        val aliceKeys = requireImpl { NoisePrimitives.x25519GenerateKeyPair() } ?: return
        val bobKeys = NoisePrimitives.x25519GenerateKeyPair()
        val (aliceTx, bobTx) = completeHandshake(aliceKeys, bobKeys)

        // If Alice sends a message with her sendCipher, Bob decrypts it with his receiveCipher.
        val msg = "encrypted message".encodeToByteArray()
        val ct = aliceTx.sendCipher.encryptWithAd(ByteArray(0), msg)
        val pt = bobTx.receiveCipher.decryptWithAd(ByteArray(0), ct)
        assertContentEquals(msg, pt)

        // Reverse direction: Bob sends, Alice decrypts
        val reply = "reply".encodeToByteArray()
        val ct2 = bobTx.sendCipher.encryptWithAd(ByteArray(0), reply)
        val pt2 = aliceTx.receiveCipher.decryptWithAd(ByteArray(0), ct2)
        assertContentEquals(reply, pt2)
    }

    @Test
    fun transport_encrypts_thousand_messages_in_order() {
        val aliceKeys = requireImpl { NoisePrimitives.x25519GenerateKeyPair() } ?: return
        val bobKeys = NoisePrimitives.x25519GenerateKeyPair()
        val (aliceTx, bobTx) = completeHandshake(aliceKeys, bobKeys)

        for (i in 0 until 1000) {
            val msg = "msg-$i".encodeToByteArray()
            val ct = aliceTx.sendCipher.encryptWithAd(ByteArray(0), msg)
            val pt = bobTx.receiveCipher.decryptWithAd(ByteArray(0), ct)
            assertContentEquals(msg, pt, "Message #$i does not match")
        }

        // Both nonces advanced to 1000 (encrypts==decrypts).
        assertEquals(1000L, aliceTx.sendCipher.nonce())
        assertEquals(1000L, bobTx.receiveCipher.nonce())
    }

    @Test
    fun transport_replay_rejected() {
        val aliceKeys = requireImpl { NoisePrimitives.x25519GenerateKeyPair() } ?: return
        val bobKeys = NoisePrimitives.x25519GenerateKeyPair()
        val (aliceTx, bobTx) = completeHandshake(aliceKeys, bobKeys)

        val ct = aliceTx.sendCipher.encryptWithAd(ByteArray(0), "one".encodeToByteArray())
        // Bob decrypts → nonce 0 OK
        assertContentEquals("one".encodeToByteArray(), bobTx.receiveCipher.decryptWithAd(ByteArray(0), ct))
        // Replay of the same ciphertext: Bob now expects nonce 1, not 0 → AEAD fails.
        assertFails { bobTx.receiveCipher.decryptWithAd(ByteArray(0), ct) }
    }

    @Test
    fun tampered_ciphertext_rejected() {
        val aliceKeys = requireImpl { NoisePrimitives.x25519GenerateKeyPair() } ?: return
        val bobKeys = NoisePrimitives.x25519GenerateKeyPair()
        val (aliceTx, bobTx) = completeHandshake(aliceKeys, bobKeys)

        val ct = aliceTx.sendCipher.encryptWithAd(ByteArray(0), "message".encodeToByteArray())
        ct[0] = (ct[0].toInt() xor 0xFF).toByte()
        assertFails { bobTx.receiveCipher.decryptWithAd(ByteArray(0), ct) }
    }

    @Test
    fun rekey_produces_new_keystream() {
        val aliceKeys = requireImpl { NoisePrimitives.x25519GenerateKeyPair() } ?: return
        val bobKeys = NoisePrimitives.x25519GenerateKeyPair()
        val (aliceTx, bobTx) = completeHandshake(aliceKeys, bobKeys)

        // Send one before the rekey
        val ct1 = aliceTx.sendCipher.encryptWithAd(ByteArray(0), "before".encodeToByteArray())
        assertContentEquals("before".encodeToByteArray(), bobTx.receiveCipher.decryptWithAd(ByteArray(0), ct1))

        // Ambos rotan
        aliceTx.sendCipher.rekey()
        bobTx.receiveCipher.rekey()

        // After the rekey they must keep talking; the nonce keeps advancing.
        val ct2 = aliceTx.sendCipher.encryptWithAd(ByteArray(0), "después".encodeToByteArray())
        assertContentEquals("después".encodeToByteArray(), bobTx.receiveCipher.decryptWithAd(ByteArray(0), ct2))
    }

    @Test
    fun handshake_hash_matches_between_parties() {
        val aliceKeys = requireImpl { NoisePrimitives.x25519GenerateKeyPair() } ?: return
        val bobKeys = NoisePrimitives.x25519GenerateKeyPair()
        val (aliceHash, bobHash) = completeHandshakeHashes(aliceKeys, bobKeys)
        assertContentEquals(aliceHash, bobHash)
        assertEquals(32, aliceHash.size)
    }

    @Test
    fun nonce_format_layout() {
        // Spec: 4 bytes zero (BE) || 8 bytes counter (LE)
        val nonce = CipherState.formatNonce(1L)
        val expected = byteArrayOf(0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0)
        assertContentEquals(expected, nonce)

        val nonce256 = CipherState.formatNonce(256L)
        val expected256 = byteArrayOf(0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0)
        assertContentEquals(expected256, nonce256)
    }

    // ----- Helpers -----

    private fun completeHandshake(
        aliceKeys: com.neomambi.freedom.mesh.crypto.KeyPair,
        bobKeys: com.neomambi.freedom.mesh.crypto.KeyPair,
    ): Pair<HandshakeState.TransportPair, HandshakeState.TransportPair> {
        val alice = HandshakeState.initiator(aliceKeys)
        val bob = HandshakeState.responder(bobKeys)

        val m1 = alice.writeMessage(ByteArray(0)); bob.readMessage(m1.message)
        val m2 = bob.writeMessage(ByteArray(0));   alice.readMessage(m2.message)
        val m3 = alice.writeMessage(ByteArray(0)); val r3 = bob.readMessage(m3.message)
        return m3.transport!! to r3.transport!!
    }

    private fun completeHandshakeHashes(
        aliceKeys: com.neomambi.freedom.mesh.crypto.KeyPair,
        bobKeys: com.neomambi.freedom.mesh.crypto.KeyPair,
    ): Pair<ByteArray, ByteArray> {
        val alice = HandshakeState.initiator(aliceKeys)
        val bob = HandshakeState.responder(bobKeys)

        val m1 = alice.writeMessage(ByteArray(0)); bob.readMessage(m1.message)
        val m2 = bob.writeMessage(ByteArray(0));   alice.readMessage(m2.message)
        val m3 = alice.writeMessage(ByteArray(0)); val r3 = bob.readMessage(m3.message)
        return m3.handshakeHash!! to r3.handshakeHash!!
    }
}
